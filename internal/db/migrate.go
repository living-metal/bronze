package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

const (
	// DefaultRiverSchema is the dedicated Postgres schema isolating River tables
	// from tenant RLS policies and sqlc schema parsing.
	DefaultRiverSchema = "river"

	// migrationAdvisoryLockKey is a fixed 64-bit PostgreSQL advisory lock key
	// ("BRONZEMG") serializing concurrent migrate up/down invocations across processes.
	migrationAdvisoryLockKey int64 = 0x42524f4e5a454d47

	// defaultAdvancePartitionMonths ensures every `bronze migrate up` keeps at least
	// 12 future monthly raw_events partitions pre-created ahead of traffic.
	defaultAdvancePartitionMonths = 12
)

var (
	// ErrNoSQLMigrations indicates the migrations directory contains no .sql files.
	ErrNoSQLMigrations = errors.New("no SQL migration files found")
	// ErrDestructiveRollbackRefused indicates rolling back migration 1 requires explicit opt-in.
	ErrDestructiveRollbackRefused = errors.New("refusing to roll back initial schema migration (drops all application tables); pass --allow-destructive to override")
)

// MigrateOptions configures goose and River schema migrations.
type MigrateOptions struct {
	MigrationsFS fs.FS
	RiverSchema  string
	Logger       *slog.Logger
}

// MigrateDownOptions controls rollback safety checks.
type MigrateDownOptions struct {
	AllowDestructive bool
}

// MigrateUp runs pending application migrations via goose, ensures advance
// monthly raw_events partitions exist and applies River queue migrations inside
// the configured River schema, serialized via a PostgreSQL advisory lock.
// Both must be executed using the bronze_migrator role.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool, opts MigrateOptions) error {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}

	schema := strings.TrimSpace(opts.RiverSchema)
	if schema == "" {
		schema = DefaultRiverSchema
	}

	return withMigrationAdvisoryLock(ctx, pool, func() error {
		if err := runGooseUp(ctx, pool, opts.MigrationsFS); err != nil {
			return err
		}

		if err := ensureFutureRawEventsPartitions(ctx, pool); err != nil {
			return err
		}

		migrator, err := rivermigrate.New(riverpgxv5.New(pool), &rivermigrate.Config{
			Schema: schema,
			Logger: opts.Logger,
		})
		if err != nil {
			return fmt.Errorf("create river migrator: %w", err)
		}

		if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
			return fmt.Errorf("apply river migrations in schema %q: %w", schema, err)
		}

		return nil
	})
}

// MigrateDown rolls back the most recently applied goose application migration,
// refusing to roll back the destructive initial schema (version 1) unless
// AllowDestructive is explicitly enabled via MigrateDownWithOptions.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, migrationsFS fs.FS) error {
	return MigrateDownWithOptions(ctx, pool, migrationsFS, MigrateDownOptions{})
}

// MigrateDownWithOptions serializes rollbacks via a PostgreSQL advisory lock,
// checks the current database version, enforces destructive-rollback protection
// on migration 1 and rolls back the exact approved version via ApplyVersion.
func MigrateDownWithOptions(ctx context.Context, pool *pgxpool.Pool, migrationsFS fs.FS, opts MigrateDownOptions) error {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}

	hasSQL, err := HasSQLMigrations(migrationsFS)
	if err != nil {
		return err
	}
	if !hasSQL {
		return ErrNoSQLMigrations
	}

	return withMigrationAdvisoryLock(ctx, pool, func() error {
		sqlDB := stdlib.OpenDBFromPool(pool)
		defer func() {
			_ = sqlDB.Close()
		}()

		provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrationsFS)
		if err != nil {
			return fmt.Errorf("create goose provider: %w", err)
		}

		version, err := provider.GetDBVersion(ctx)
		if err != nil {
			return fmt.Errorf("read current migration version: %w", err)
		}
		if version <= 0 {
			return errors.New("no applied goose migrations to roll back")
		}
		if version <= 1 && !opts.AllowDestructive {
			return ErrDestructiveRollbackRefused
		}

		if _, err := provider.ApplyVersion(ctx, version, false); err != nil {
			return fmt.Errorf("rollback goose migration %d: %w", version, err)
		}
		return nil
	})
}

// withMigrationAdvisoryLock serializes migration operations across processes using
// a PostgreSQL session-level advisory lock. Callers must use a direct or session-pooled
// PostgreSQL connection (PgBouncer transaction pooling does not support session advisory
// locks) and configure pool MaxConns >= 2 so the pinned lock connection cannot starve
// migration queries.
func withMigrationAdvisoryLock(ctx context.Context, pool *pgxpool.Pool, fn func() error) error {
	if pool.Config().MaxConns < 2 {
		return fmt.Errorf("migration pool requires MaxConns >= 2 to hold advisory lock alongside migration queries (got %d)", pool.Config().MaxConns)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection for migration lock: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationAdvisoryLockKey); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, unlockErr := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", migrationAdvisoryLockKey); unlockErr != nil {
			// Close the underlying connection so PostgreSQL immediately releases the session lock.
			if closeErr := conn.Conn().Close(unlockCtx); closeErr != nil {
				return
			}
		}
	}()

	return fn()
}

func ensureFutureRawEventsPartitions(ctx context.Context, pool *pgxpool.Pool) error {
	var exists bool
	if err := pool.QueryRow(
		ctx,
		"SELECT to_regprocedure('public.ensure_raw_events_partitions(integer)') IS NOT NULL",
	).Scan(&exists); err != nil {
		return fmt.Errorf("check raw_events partition helper: %w", err)
	}
	if !exists {
		return nil
	}
	if _, err := pool.Exec(ctx, "SELECT public.ensure_raw_events_partitions($1)", defaultAdvancePartitionMonths); err != nil {
		return fmt.Errorf("ensure future raw_events partitions: %w", err)
	}
	return nil
}

func runGooseUp(ctx context.Context, pool *pgxpool.Pool, migrationsFS fs.FS) error {
	hasSQL, err := HasSQLMigrations(migrationsFS)
	if err != nil {
		return err
	}
	if !hasSQL {
		return ErrNoSQLMigrations
	}

	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() {
		_ = sqlDB.Close()
	}()

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrationsFS)
	if err != nil {
		return fmt.Errorf("create goose provider: %w", err)
	}

	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply goose migrations: %w", err)
	}
	return nil
}

// HasSQLMigrations reports whether migrationsFS contains at least one top-level .sql file.
func HasSQLMigrations(migrationsFS fs.FS) (bool, error) {
	if migrationsFS == nil {
		return false, nil
	}
	entries, err := fs.ReadDir(migrationsFS, ".")
	if err != nil {
		return false, fmt.Errorf("read migrations directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			return true, nil
		}
	}
	return false, nil
}
