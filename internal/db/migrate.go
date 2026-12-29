package db

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
)

// DefaultRiverSchema is the dedicated Postgres schema isolating River tables
// from tenant RLS policies and sqlc schema parsing.
const DefaultRiverSchema = "river"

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

// MigrateUp runs pending application migrations via goose and River queue
// migrations via rivermigrate inside the configured River schema.
// Both must be executed using the bronze_migrator role.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool, opts MigrateOptions) error {
	if pool == nil {
		return errors.New("postgres pool must not be nil")
	}

	schema := strings.TrimSpace(opts.RiverSchema)
	if schema == "" {
		schema = DefaultRiverSchema
	}

	if err := runGooseUp(ctx, pool, opts.MigrationsFS); err != nil {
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
}

// MigrateDown rolls back the most recently applied goose application migration,
// refusing to roll back the destructive initial schema (version 1) unless
// AllowDestructive is explicitly enabled via MigrateDownWithOptions.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, migrationsFS fs.FS) error {
	return MigrateDownWithOptions(ctx, pool, migrationsFS, MigrateDownOptions{})
}

// MigrateDownWithOptions rolls back the most recently applied goose application
// migration while enforcing destructive-rollback protection on migration 1.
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

	if _, err := provider.Down(ctx); err != nil {
		return fmt.Errorf("rollback goose migration: %w", err)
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
