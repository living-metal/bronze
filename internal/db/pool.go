// Package db manages PostgreSQL pgx/v5 connection pools, RLS tenant contexts and schema migrations.
package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/config"
)

const (
	// AppRoleName is the required least-privilege PostgreSQL role for runtime commands.
	AppRoleName = "bronze_app"
	// MigratorRoleName is the required PostgreSQL table-owner role for schema migrations.
	MigratorRoleName = "bronze_migrator"
)

// DefaultConnectTimeout bounds startup TCP connection and ping checks in NewPool.
const DefaultConnectTimeout = 10 * time.Second

// PoolConfig configures a PostgreSQL pgxpool connection pool.
type PoolConfig struct {
	DatabaseURL       config.Secret
	SimpleProtocol    bool
	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	ConnectTimeout    time.Duration
}

// ParsePoolConfig parses and applies PoolConfig settings onto a pgxpool.Config.
// When SimpleProtocol is true, it enables pgx.QueryExecModeSimpleProtocol for
// compatibility with PgBouncer and other transaction poolers.
func ParsePoolConfig(cfg PoolConfig) (*pgxpool.Config, error) {
	if cfg.DatabaseURL.IsEmpty() {
		return nil, errors.New("database URL must not be empty")
	}
	if cfg.MaxConns < 0 {
		return nil, errors.New("max conns must not be negative")
	}
	if cfg.MinConns < 0 {
		return nil, errors.New("min conns must not be negative")
	}
	if cfg.MaxConns > 0 && cfg.MinConns > cfg.MaxConns {
		return nil, errors.New("min conns must not exceed max conns")
	}
	if cfg.ConnectTimeout < 0 {
		return nil, errors.New("connect timeout must not be negative")
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL.Value())
	if err != nil {
		// Never wrap raw pgconn/url parse errors that may embed unredacted credentials.
		return nil, errors.New("parse postgres config: invalid database connection string")
	}

	if cfg.SimpleProtocol {
		poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	}
	if cfg.MaxConns > 0 {
		poolCfg.MaxConns = cfg.MaxConns
	}
	if cfg.MinConns > 0 {
		poolCfg.MinConns = cfg.MinConns
	}
	if cfg.MaxConnLifetime > 0 {
		poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	if cfg.HealthCheckPeriod > 0 {
		poolCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	}
	if cfg.ConnectTimeout > 0 {
		poolCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	} else if poolCfg.ConnConfig.ConnectTimeout <= 0 {
		poolCfg.ConnConfig.ConnectTimeout = DefaultConnectTimeout
	}

	return poolCfg, nil
}

// NewPool creates and verifies a PostgreSQL connection pool using pgx/v5 with
// a bounded startup ping timeout.
func NewPool(ctx context.Context, cfg PoolConfig) (*pgxpool.Pool, error) {
	poolCfg, err := ParsePoolConfig(cfg)
	if err != nil {
		return nil, err
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create postgres pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, poolCfg.ConnConfig.ConnectTimeout)
	defer cancel()

	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	return pool, nil
}

const verifyRoleSQL = `
SELECT current_user, rolsuper, rolbypassrls
FROM pg_roles
WHERE rolname = current_user
`

// VerifyAppRole verifies that runtime commands (serve, worker) connect as the
// least-privilege bronze_app role with NOSUPERUSER and NOBYPASSRLS so PostgreSQL
// FORCE ROW LEVEL SECURITY is always enforced.
func VerifyAppRole(ctx context.Context, q RowQuerier) error {
	if q == nil {
		return errors.New("row querier must not be nil")
	}
	var (
		roleName  string
		superUser bool
		bypassRLS bool
	)
	if err := q.QueryRow(ctx, verifyRoleSQL).Scan(&roleName, &superUser, &bypassRLS); err != nil {
		return fmt.Errorf("verify postgres app role: %w", err)
	}
	if roleName != AppRoleName || superUser || bypassRLS {
		return fmt.Errorf(
			"runtime database role must be %s (NOSUPERUSER, NOBYPASSRLS); got role=%q superuser=%t bypassrls=%t",
			AppRoleName, roleName, superUser, bypassRLS,
		)
	}
	return nil
}

// VerifyMigratorRole verifies that migration commands connect as the non-superuser
// bronze_migrator table-owner role.
func VerifyMigratorRole(ctx context.Context, q RowQuerier) error {
	if q == nil {
		return errors.New("row querier must not be nil")
	}
	var (
		roleName  string
		superUser bool
		bypassRLS bool
	)
	if err := q.QueryRow(ctx, verifyRoleSQL).Scan(&roleName, &superUser, &bypassRLS); err != nil {
		return fmt.Errorf("verify postgres migrator role: %w", err)
	}
	if roleName != MigratorRoleName || superUser {
		return fmt.Errorf(
			"migrator database role must be %s (NOSUPERUSER); got role=%q superuser=%t",
			MigratorRoleName, roleName, superUser,
		)
	}
	return nil
}

const verifyRuntimeReadinessSQL = `
SELECT
  current_user,
  rolsuper,
  rolbypassrls,
  CASE
    WHEN to_regprocedure('public.resolve_source_context(uuid)') IS NOT NULL
    THEN has_function_privilege(current_user, 'public.resolve_source_context(uuid)', 'EXECUTE')
    ELSE false
  END AS can_resolve_source,
  CASE
    WHEN to_regprocedure('public.authenticate_api_key(text)') IS NOT NULL
    THEN has_function_privilege(current_user, 'public.authenticate_api_key(text)', 'EXECUTE')
    ELSE false
  END AS can_auth_api_key,
  CASE
    WHEN to_regclass('public.raw_events') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.raw_events', 'SELECT, INSERT')
    ELSE false
  END AS can_use_raw_events,
  CASE
    WHEN to_regclass('public.raw_event_dedup') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.raw_event_dedup', 'SELECT, INSERT')
    ELSE false
  END AS can_use_dedup,
  CASE
    WHEN to_regclass('public.sources') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.sources', 'SELECT')
    ELSE false
  END AS can_read_sources,
  CASE
    WHEN to_regclass('public.tenants') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.tenants', 'SELECT')
    ELSE false
  END AS can_read_tenants,
  CASE
    WHEN to_regclass($1 || '.river_job') IS NOT NULL
    THEN has_table_privilege(current_user, $1 || '.river_job', 'SELECT, INSERT')
    ELSE false
  END AS can_use_river_job
FROM pg_roles
WHERE rolname = current_user
`

// VerifyRuntimeReadiness performs a single inexpensive catalog query verifying
// that PostgreSQL is reachable as bronze_app (NOSUPERUSER, NOBYPASSRLS) and that
// required application tables, SECURITY DEFINER functions and River tables exist
// with the expected runtime privileges.
func VerifyRuntimeReadiness(ctx context.Context, q RowQuerier, riverSchema string) error {
	if q == nil {
		return errors.New("row querier must not be nil")
	}
	schema := strings.TrimSpace(riverSchema)
	if schema == "" {
		schema = DefaultRiverSchema
	}

	var (
		roleName         string
		superUser        bool
		bypassRLS        bool
		canResolveSource bool
		canAuthAPIKey    bool
		canUseRawEvents  bool
		canUseDedup      bool
		canReadSources   bool
		canReadTenants   bool
		canUseRiverJob   bool
	)
	if err := q.QueryRow(ctx, verifyRuntimeReadinessSQL, schema).Scan(
		&roleName,
		&superUser,
		&bypassRLS,
		&canResolveSource,
		&canAuthAPIKey,
		&canUseRawEvents,
		&canUseDedup,
		&canReadSources,
		&canReadTenants,
		&canUseRiverJob,
	); err != nil {
		return fmt.Errorf("verify postgres runtime readiness: %w", err)
	}

	if roleName != AppRoleName || superUser || bypassRLS {
		return fmt.Errorf(
			"runtime database role must be %s (NOSUPERUSER, NOBYPASSRLS); got role=%q superuser=%t bypassrls=%t",
			AppRoleName, roleName, superUser, bypassRLS,
		)
	}
	if !canResolveSource {
		return errors.New("missing or inaccessible public.resolve_source_context(uuid); run bronze migrate up")
	}
	if !canAuthAPIKey {
		return errors.New("missing or inaccessible public.authenticate_api_key(text); run bronze migrate up")
	}
	if !canUseRawEvents {
		return errors.New("missing or inaccessible public.raw_events; run bronze migrate up")
	}
	if !canUseDedup {
		return errors.New("missing or inaccessible public.raw_event_dedup; run bronze migrate up")
	}
	if !canReadSources {
		return errors.New("missing or inaccessible public.sources; run bronze migrate up")
	}
	if !canReadTenants {
		return errors.New("missing or inaccessible public.tenants; run bronze migrate up")
	}
	if !canUseRiverJob {
		return fmt.Errorf("missing or inaccessible %s.river_job; run bronze migrate up", schema)
	}
	return nil
}
