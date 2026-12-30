// Package db manages PostgreSQL pgx/v5 connection pools, RLS tenant contexts and schema migrations.
package db

import (
	"context"
	"errors"
	"fmt"
	"os"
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
    WHEN to_regprocedure('public.lock_tenant_for_ingest()') IS NOT NULL
    THEN has_function_privilege(current_user, 'public.lock_tenant_for_ingest()', 'EXECUTE')
    ELSE false
  END AS can_lock_tenant,
  CASE
    WHEN to_regclass('public.raw_events') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.raw_events', 'SELECT')
      AND has_table_privilege(current_user, 'public.raw_events', 'INSERT')
    ELSE false
  END AS can_use_raw_events,
  CASE
    WHEN to_regclass('public.raw_event_dedup') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.raw_event_dedup', 'SELECT')
      AND has_table_privilege(current_user, 'public.raw_event_dedup', 'INSERT')
    ELSE false
  END AS can_use_dedup,
  CASE
    WHEN to_regclass('public.sources') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.sources', 'SELECT')
      AND has_table_privilege(current_user, 'public.sources', 'INSERT')
      AND has_table_privilege(current_user, 'public.sources', 'UPDATE')
    ELSE false
  END AS can_use_sources,
  CASE
    WHEN to_regclass('public.api_keys') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.api_keys', 'SELECT')
      AND has_table_privilege(current_user, 'public.api_keys', 'INSERT')
      AND has_table_privilege(current_user, 'public.api_keys', 'UPDATE')
      AND EXISTS (
        SELECT 1
        FROM pg_attribute
        WHERE attrelid = to_regclass('public.api_keys')
          AND attname = 'created_by_key_id'
          AND NOT attisdropped
      )
    ELSE false
  END AS can_use_api_keys,
  CASE
    WHEN to_regclass('public.tenants') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.tenants', 'SELECT')
    ELSE false
  END AS can_read_tenants,
  CASE
    WHEN to_regclass('public.canonical_events') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.canonical_events', 'SELECT')
      AND has_table_privilege(current_user, 'public.canonical_events', 'INSERT')
    ELSE false
  END AS can_use_canonical_events,
  CASE
    WHEN to_regclass('public.ledger_entries') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.ledger_entries', 'SELECT')
      AND has_table_privilege(current_user, 'public.ledger_entries', 'INSERT')
    ELSE false
  END AS can_use_ledger_entries,
  CASE
    WHEN to_regclass('public.transactions') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.transactions', 'SELECT')
      AND has_table_privilege(current_user, 'public.transactions', 'INSERT')
      AND has_table_privilege(current_user, 'public.transactions', 'UPDATE')
    ELSE false
  END AS can_use_transactions,
  CASE
    WHEN to_regclass('public.routes') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.routes', 'SELECT')
      AND has_table_privilege(current_user, 'public.routes', 'INSERT')
      AND has_table_privilege(current_user, 'public.routes', 'UPDATE')
    ELSE false
  END AS can_use_routes,
  CASE
    WHEN to_regclass('public.route_revisions') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.route_revisions', 'SELECT')
      AND has_table_privilege(current_user, 'public.route_revisions', 'INSERT')
    ELSE false
  END AS can_use_route_revisions,
  CASE
    WHEN to_regclass('public.deliveries') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.deliveries', 'SELECT')
      AND has_table_privilege(current_user, 'public.deliveries', 'INSERT')
      AND has_table_privilege(current_user, 'public.deliveries', 'UPDATE')
    ELSE false
  END AS can_use_deliveries,
  CASE
    WHEN to_regclass('public.delivery_attempts') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.delivery_attempts', 'SELECT')
      AND has_table_privilege(current_user, 'public.delivery_attempts', 'INSERT')
    ELSE false
  END AS can_use_delivery_attempts,
  CASE
    WHEN to_regclass('public.dlq_entries') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.dlq_entries', 'SELECT')
      AND has_table_privilege(current_user, 'public.dlq_entries', 'INSERT')
      AND has_table_privilege(current_user, 'public.dlq_entries', 'UPDATE')
    ELSE false
  END AS can_use_dlq_entries,
  CASE
    WHEN to_regclass('public.route_breaker_state') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.route_breaker_state', 'SELECT')
      AND has_table_privilege(current_user, 'public.route_breaker_state', 'INSERT')
      AND has_table_privilege(current_user, 'public.route_breaker_state', 'UPDATE')
    ELSE false
  END AS can_use_route_breaker_state,
  CASE
    WHEN to_regclass('public.route_breaker_leases') IS NOT NULL
    THEN has_table_privilege(current_user, 'public.route_breaker_leases', 'SELECT')
      AND has_table_privilege(current_user, 'public.route_breaker_leases', 'INSERT')
      AND has_table_privilege(current_user, 'public.route_breaker_leases', 'DELETE')
    ELSE false
  END AS can_use_route_breaker_leases,
  CASE
    WHEN to_regclass($1 || '.river_job') IS NOT NULL
    THEN has_table_privilege(current_user, $1 || '.river_job', 'SELECT')
      AND has_table_privilege(current_user, $1 || '.river_job', 'INSERT')
      AND has_table_privilege(current_user, $1 || '.river_job', 'UPDATE')
      AND has_table_privilege(current_user, $1 || '.river_job', 'DELETE')
    ELSE false
  END AS can_use_river_job,
  CASE
    WHEN to_regclass($1 || '.river_leader') IS NOT NULL
    THEN has_table_privilege(current_user, $1 || '.river_leader', 'SELECT')
      AND has_table_privilege(current_user, $1 || '.river_leader', 'INSERT')
      AND has_table_privilege(current_user, $1 || '.river_leader', 'UPDATE')
      AND has_table_privilege(current_user, $1 || '.river_leader', 'DELETE')
    ELSE false
  END AS can_use_river_leader,
  CASE
    WHEN to_regclass($1 || '.river_job_id_seq') IS NOT NULL
    THEN has_sequence_privilege(current_user, $1 || '.river_job_id_seq', 'USAGE')
      AND has_sequence_privilege(current_user, $1 || '.river_job_id_seq', 'SELECT')
    ELSE false
  END AS can_use_river_seq
FROM pg_roles
WHERE rolname = current_user
`

// VerifyRuntimeReadiness performs a single inexpensive catalog query verifying
// that PostgreSQL is reachable as bronze_app (NOSUPERUSER, NOBYPASSRLS) and that
// required application tables, SECURITY DEFINER functions and River tables exist
// with both read and write privileges checked separately.
func VerifyRuntimeReadiness(ctx context.Context, q RowQuerier, riverSchema string) error {
	if q == nil {
		return errors.New("row querier must not be nil")
	}
	schema := strings.TrimSpace(riverSchema)
	if schema == "" {
		schema = DefaultRiverSchema
	}

	var (
		roleName                 string
		superUser                bool
		bypassRLS                bool
		canResolveSource         bool
		canAuthAPIKey            bool
		canLockTenant            bool
		canUseRawEvents          bool
		canUseDedup              bool
		canUseSources            bool
		canUseAPIKeys            bool
		canReadTenants           bool
		canUseCanonicalEvents    bool
		canUseLedgerEntries      bool
		canUseTransactions       bool
		canUseRoutes             bool
		canUseRouteRevisions     bool
		canUseDeliveries         bool
		canUseDeliveryAttempts   bool
		canUseDLQEntries         bool
		canUseRouteBreakerState  bool
		canUseRouteBreakerLeases bool
		canUseRiverJob           bool
		canUseRiverLeader        bool
		canUseRiverSeq           bool
	)
	if err := q.QueryRow(ctx, verifyRuntimeReadinessSQL, schema).Scan(
		&roleName,
		&superUser,
		&bypassRLS,
		&canResolveSource,
		&canAuthAPIKey,
		&canLockTenant,
		&canUseRawEvents,
		&canUseDedup,
		&canUseSources,
		&canUseAPIKeys,
		&canReadTenants,
		&canUseCanonicalEvents,
		&canUseLedgerEntries,
		&canUseTransactions,
		&canUseRoutes,
		&canUseRouteRevisions,
		&canUseDeliveries,
		&canUseDeliveryAttempts,
		&canUseDLQEntries,
		&canUseRouteBreakerState,
		&canUseRouteBreakerLeases,
		&canUseRiverJob,
		&canUseRiverLeader,
		&canUseRiverSeq,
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
	if !canLockTenant {
		return errors.New("missing or inaccessible public.lock_tenant_for_ingest(); run bronze migrate up")
	}
	if !canUseRawEvents {
		return errors.New("missing SELECT/INSERT privileges on public.raw_events; run bronze migrate up")
	}
	if !canUseDedup {
		return errors.New("missing SELECT/INSERT privileges on public.raw_event_dedup; run bronze migrate up")
	}
	if !canUseSources {
		return errors.New("missing SELECT/INSERT/UPDATE privileges on public.sources; run bronze migrate up")
	}
	if !canUseAPIKeys {
		return errors.New("missing SELECT/INSERT/UPDATE privileges or columns on public.api_keys; run bronze migrate up")
	}
	if !canReadTenants {
		return errors.New("missing SELECT privilege on public.tenants; run bronze migrate up")
	}
	if !canUseCanonicalEvents {
		return errors.New("missing SELECT/INSERT privileges on public.canonical_events; run bronze migrate up")
	}
	if !canUseLedgerEntries {
		return errors.New("missing SELECT/INSERT privileges on public.ledger_entries; run bronze migrate up")
	}
	if !canUseTransactions {
		return errors.New("missing SELECT/INSERT/UPDATE privileges on public.transactions; run bronze migrate up")
	}
	if !canUseRoutes {
		return errors.New("missing SELECT/INSERT/UPDATE privileges on public.routes; run bronze migrate up")
	}
	if !canUseRouteRevisions {
		return errors.New("missing SELECT/INSERT privileges on public.route_revisions; run bronze migrate up")
	}
	if !canUseDeliveries {
		return errors.New("missing SELECT/INSERT/UPDATE privileges on public.deliveries; run bronze migrate up")
	}
	if !canUseDeliveryAttempts {
		return errors.New("missing SELECT/INSERT privileges on public.delivery_attempts; run bronze migrate up")
	}
	if !canUseDLQEntries {
		return errors.New("missing SELECT/INSERT/UPDATE privileges on public.dlq_entries; run bronze migrate up")
	}
	if !canUseRouteBreakerState {
		return errors.New("missing SELECT/INSERT/UPDATE privileges on public.route_breaker_state; run bronze migrate up")
	}
	if !canUseRouteBreakerLeases {
		return errors.New("missing SELECT/INSERT/DELETE privileges on public.route_breaker_leases; run bronze migrate up")
	}
	if !canUseRiverJob {
		return fmt.Errorf("missing SELECT/INSERT/UPDATE/DELETE privileges on %s.river_job; run bronze migrate up", schema)
	}
	if !canUseRiverLeader {
		return fmt.Errorf("missing SELECT/INSERT/UPDATE/DELETE privileges on %s.river_leader; run bronze migrate up", schema)
	}
	if !canUseRiverSeq {
		return fmt.Errorf("missing USAGE/SELECT privileges on %s.river_job_id_seq; run bronze migrate up", schema)
	}
	return nil
}

// VerifyDisposableTestDB verifies before running any migrations or test workers
// that both the migrator and app connections target the exact same disposable
// `*_test` database (unless BRONZE_ALLOW_DESTRUCTIVE_MIGRATE_TEST=1 is explicitly set).
func VerifyDisposableTestDB(ctx context.Context, migratorQ, appQ RowQuerier) error {
	if migratorQ == nil || appQ == nil {
		return errors.New("migrator and app queriers must not be nil")
	}
	var migratorDB, appDB string
	if err := migratorQ.QueryRow(ctx, "SELECT current_database()").Scan(&migratorDB); err != nil {
		return fmt.Errorf("read migrator current_database(): %w", err)
	}
	if err := appQ.QueryRow(ctx, "SELECT current_database()").Scan(&appDB); err != nil {
		return fmt.Errorf("read app current_database(): %w", err)
	}
	if migratorDB != appDB {
		return fmt.Errorf("integration test pools target different databases: migrator=%q app=%q", migratorDB, appDB)
	}
	return checkDisposableDBName(migratorDB)
}

// VerifyDisposableTestDBSingle verifies that a single test connection targets a
// disposable `*_test` database before starting test workers or mutating state.
func VerifyDisposableTestDBSingle(ctx context.Context, q RowQuerier) error {
	if q == nil {
		return errors.New("row querier must not be nil")
	}
	var dbName string
	if err := q.QueryRow(ctx, "SELECT current_database()").Scan(&dbName); err != nil {
		return fmt.Errorf("read current_database(): %w", err)
	}
	return checkDisposableDBName(dbName)
}

func checkDisposableDBName(dbName string) error {
	if strings.HasSuffix(dbName, "_test") || os.Getenv("BRONZE_ALLOW_DESTRUCTIVE_MIGRATE_TEST") == "1" {
		return nil
	}
	return fmt.Errorf("refusing to run integration tests against non-test database %q; point BRONZE_TEST_* at a disposable *_test database (e.g. bronze_test)", dbName)
}
