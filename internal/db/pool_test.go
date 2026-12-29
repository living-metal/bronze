package db

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/internal/config"
)

func TestParsePoolConfig(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:       config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable"),
		SimpleProtocol:    true,
		MaxConns:          15,
		MinConns:          3,
		MaxConnLifetime:   30 * time.Minute,
		MaxConnIdleTime:   5 * time.Minute,
		HealthCheckPeriod: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}

	if cfg.ConnConfig.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Fatalf("DefaultQueryExecMode = %v, want %v", cfg.ConnConfig.DefaultQueryExecMode, pgx.QueryExecModeSimpleProtocol)
	}
	if cfg.MaxConns != 15 || cfg.MinConns != 3 {
		t.Fatalf("pool conns (min, max) = (%d, %d), want (3, 15)", cfg.MinConns, cfg.MaxConns)
	}
}

func TestParsePoolConfigPreservesDSNMinConnsWhenUnset(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?pool_min_conns=4&pool_max_conns=12"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if cfg.MinConns != 4 || cfg.MaxConns != 12 {
		t.Fatalf("DSN pool conns (min, max) = (%d, %d), want (4, 12)", cfg.MinConns, cfg.MaxConns)
	}
}

func TestParsePoolConfigValidationAndNoPasswordLeak(t *testing.T) {
	t.Parallel()

	if _, err := ParsePoolConfig(PoolConfig{}); err == nil {
		t.Fatal("expected error for empty DatabaseURL")
	}
	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze"),
		MaxConns:    -1,
	}); err == nil {
		t.Fatal("expected error for negative MaxConns")
	}
	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze"),
		MinConns:    -1,
	}); err == nil {
		t.Fatal("expected error for negative MinConns")
	}
	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze"),
		MaxConns:    5,
		MinConns:    10,
	}); err == nil {
		t.Fatal("expected error when MinConns > MaxConns")
	}

	const syntheticPass = "synthetic_pw_%ZZ_must_not_leak"
	_, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:" + syntheticPass + "@127.0.0.1:5432/bronze"),
	})
	if err == nil {
		t.Fatal("expected error for malformed DatabaseURL")
	}
	if strings.Contains(err.Error(), "synthetic_pw") {
		t.Fatalf("ParsePoolConfig error leaked password: %q", err.Error())
	}
}

type failingFS struct{}

func (failingFS) Open(_ string) (fs.File, error) {
	return nil, fs.ErrPermission
}

func TestHasSQLMigrations(t *testing.T) {
	t.Parallel()

	has, err := HasSQLMigrations(nil)
	if err != nil || has {
		t.Fatalf("HasSQLMigrations(nil) = (%v, %v), want (false, nil)", has, err)
	}

	emptyFS := fstest.MapFS{
		".gitkeep": &fstest.MapFile{Data: []byte{}},
	}
	has, err = HasSQLMigrations(emptyFS)
	if err != nil || has {
		t.Fatalf("HasSQLMigrations(emptyFS) = (%v, %v), want (false, nil)", has, err)
	}

	populatedFS := fstest.MapFS{
		"00001_init.sql": &fstest.MapFile{Data: []byte("-- +goose Up\nSELECT 1;\n")},
	}
	has, err = HasSQLMigrations(populatedFS)
	if err != nil || !has {
		t.Fatalf("HasSQLMigrations(populatedFS) = (%v, %v), want (true, nil)", has, err)
	}

	if _, err := HasSQLMigrations(failingFS{}); err == nil {
		t.Fatal("expected error for unreadable migrations filesystem")
	}
	if _, err := HasSQLMigrations(os.DirFS("/nonexistent-bronze-migrations-dir")); err == nil {
		t.Fatal("expected error for nonexistent migrations directory")
	}
}

type fnRow struct {
	scanFn func(dest ...any) error
}

func (r fnRow) Scan(dest ...any) error {
	return r.scanFn(dest...)
}

type fnQuerier struct {
	row pgx.Row
}

func (q fnQuerier) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	return q.row
}

func TestVerifyRolesAndRuntimeReadiness(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	roleQuerier := func(name string, super, bypass bool) RowQuerier {
		return fnQuerier{row: fnRow{scanFn: func(dest ...any) error {
			s, ok := dest[0].(*string)
			if !ok {
				return errors.New("dest[0] is not *string")
			}
			b1, ok := dest[1].(*bool)
			if !ok {
				return errors.New("dest[1] is not *bool")
			}
			b2, ok := dest[2].(*bool)
			if !ok {
				return errors.New("dest[2] is not *bool")
			}
			*s = name
			*b1 = super
			*b2 = bypass
			return nil
		}}}
	}

	if err := VerifyAppRole(ctx, roleQuerier("bronze_app", false, false)); err != nil {
		t.Fatalf("VerifyAppRole(valid) error = %v", err)
	}
	for _, bad := range []struct {
		name   string
		super  bool
		bypass bool
	}{
		{name: "postgres", super: true, bypass: true},
		{name: "bronze_migrator", super: false, bypass: false},
		{name: "bronze_app", super: true, bypass: false},
		{name: "bronze_app", super: false, bypass: true},
	} {
		if err := VerifyAppRole(ctx, roleQuerier(bad.name, bad.super, bad.bypass)); err == nil {
			t.Fatalf("VerifyAppRole(%+v) succeeded, want error", bad)
		}
	}

	if err := VerifyMigratorRole(ctx, roleQuerier("bronze_migrator", false, false)); err != nil {
		t.Fatalf("VerifyMigratorRole(valid) error = %v", err)
	}
	if err := VerifyMigratorRole(ctx, roleQuerier("postgres", true, true)); err == nil {
		t.Fatal("VerifyMigratorRole(postgres) succeeded, want error")
	}
	if err := VerifyMigratorRole(ctx, roleQuerier("bronze_app", false, false)); err == nil {
		t.Fatal("VerifyMigratorRole(bronze_app) succeeded, want error")
	}

	readyQuerier := func(role string, super, bypass bool, flags [13]bool) RowQuerier {
		return fnQuerier{row: fnRow{scanFn: func(dest ...any) error {
			s, ok := dest[0].(*string)
			if !ok {
				return errors.New("dest[0] is not *string")
			}
			b1, ok := dest[1].(*bool)
			if !ok {
				return errors.New("dest[1] is not *bool")
			}
			b2, ok := dest[2].(*bool)
			if !ok {
				return errors.New("dest[2] is not *bool")
			}
			*s = role
			*b1 = super
			*b2 = bypass
			for i := range flags {
				bf, flagOK := dest[3+i].(*bool)
				if !flagOK {
					return errors.New("flag dest is not *bool")
				}
				*bf = flags[i]
			}
			return nil
		}}}
	}

	allOK := [13]bool{true, true, true, true, true, true, true, true, true, true, true, true, true}
	if err := VerifyRuntimeReadiness(ctx, readyQuerier("bronze_app", false, false, allOK), "river"); err != nil {
		t.Fatalf("VerifyRuntimeReadiness(all ok) error = %v", err)
	}
	if err := VerifyRuntimeReadiness(ctx, readyQuerier("postgres", true, true, allOK), "river"); err == nil {
		t.Fatal("VerifyRuntimeReadiness(superuser) succeeded, want error")
	}
	for i := range allOK {
		broken := allOK
		broken[i] = false
		if err := VerifyRuntimeReadiness(ctx, readyQuerier("bronze_app", false, false, broken), "river"); err == nil {
			t.Fatalf("VerifyRuntimeReadiness(missing check %d) succeeded, want error", i)
		}
	}

	errQuerier := fnQuerier{row: fnRow{scanFn: func(_ ...any) error { return errors.New("db down") }}}
	if err := VerifyRuntimeReadiness(ctx, errQuerier, "river"); err == nil {
		t.Fatal("VerifyRuntimeReadiness(query error) succeeded, want error")
	}
}

func TestVerifyDisposableTestDB(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbQuerier := func(name string) RowQuerier {
		return fnQuerier{row: fnRow{scanFn: func(dest ...any) error {
			s, ok := dest[0].(*string)
			if !ok {
				return errors.New("dest[0] is not *string")
			}
			*s = name
			return nil
		}}}
	}

	if err := VerifyDisposableTestDB(ctx, dbQuerier("bronze_test"), dbQuerier("bronze_test")); err != nil {
		t.Fatalf("VerifyDisposableTestDB(bronze_test) error = %v", err)
	}
	if err := VerifyDisposableTestDB(ctx, dbQuerier("bronze_test"), dbQuerier("other_test")); err == nil {
		t.Fatal("VerifyDisposableTestDB(mismatched DBs) succeeded, want error")
	}
	if err := VerifyDisposableTestDB(ctx, dbQuerier("bronze"), dbQuerier("bronze")); err == nil {
		t.Fatal("VerifyDisposableTestDB(non-test DB) succeeded, want error")
	}
	if err := VerifyDisposableTestDBSingle(ctx, dbQuerier("bronze")); err == nil {
		t.Fatal("VerifyDisposableTestDBSingle(non-test DB) succeeded, want error")
	}
	if err := VerifyDisposableTestDBSingle(ctx, dbQuerier("bronze_test")); err != nil {
		t.Fatalf("VerifyDisposableTestDBSingle(bronze_test) error = %v", err)
	}
}

func TestMigrateNilPoolErrors(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	if err := MigrateUp(ctx, nil, MigrateOptions{}); err == nil {
		t.Fatal("expected error for nil pool in MigrateUp")
	}
	if err := MigrateDown(ctx, nil, nil); err == nil {
		t.Fatal("expected error for nil pool in MigrateDown")
	}
}

func TestParsePoolConfigConnectTimeout(t *testing.T) {
	t.Parallel()

	cfg, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if cfg.ConnConfig.ConnectTimeout != DefaultConnectTimeout {
		t.Fatalf("default ConnectTimeout = %v, want %v", cfg.ConnConfig.ConnectTimeout, DefaultConnectTimeout)
	}

	dsnTimeout, err := ParsePoolConfig(PoolConfig{
		DatabaseURL: config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable&connect_timeout=7"),
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig(dsn connect_timeout) error = %v", err)
	}
	if dsnTimeout.ConnConfig.ConnectTimeout != 7*time.Second {
		t.Fatalf("DSN ConnectTimeout = %v, want 7s", dsnTimeout.ConnConfig.ConnectTimeout)
	}

	custom, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:    config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable&connect_timeout=7"),
		ConnectTimeout: 4 * time.Second,
	})
	if err != nil {
		t.Fatalf("ParsePoolConfig() error = %v", err)
	}
	if custom.ConnConfig.ConnectTimeout != 4*time.Second {
		t.Fatalf("custom ConnectTimeout = %v, want 4s", custom.ConnConfig.ConnectTimeout)
	}

	if _, err := ParsePoolConfig(PoolConfig{
		DatabaseURL:    config.Secret("postgres://bronze_app:dev@127.0.0.1:5432/bronze?sslmode=disable"),
		ConnectTimeout: -1 * time.Second,
	}); err == nil {
		t.Fatal("expected error for negative ConnectTimeout")
	}
}
