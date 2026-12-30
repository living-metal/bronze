package db_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/queue"
)

type testPools struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	appURL   config.Secret
}

var (
	ledgerTables   = []string{"canonical_events", "ledger_entries", "transactions"}
	deliveryTables = []string{"routes", "route_revisions", "deliveries", "delivery_attempts", "dlq_entries", "route_breaker_state", "route_breaker_leases"}
	tenantTables   = slices.Concat([]string{"tenants", "api_keys", "sources", "raw_event_dedup", "raw_events"}, ledgerTables, deliveryTables)

	appendOnlyDeliveryTables = []string{"route_revisions", "delivery_attempts"}
	mutableDeliveryTables    = []string{"routes", "deliveries", "dlq_entries", "route_breaker_state"}
)

func setupIntegrationPools(t *testing.T) testPools {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres RLS integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()

	migratorPool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(migratorURL),
		MaxConns:    4,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	t.Cleanup(migratorPool.Close)

	if roleErr := db.VerifyMigratorRole(ctx, migratorPool); roleErr != nil {
		t.Fatalf("VerifyMigratorRole() error = %v", roleErr)
	}

	appPool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL: config.Secret(appURL),
		MaxConns:    8,
		MinConns:    1,
	})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	// Verify tests actually execute under non-superuser, NOBYPASSRLS bronze_app
	// and that BOTH connections target the same disposable *_test database BEFORE migrating.
	if roleErr := db.VerifyAppRole(ctx, appPool); roleErr != nil {
		t.Fatalf("VerifyAppRole() error = %v", roleErr)
	}
	if dbErr := db.VerifyDisposableTestDB(ctx, migratorPool, appPool); dbErr != nil {
		t.Fatalf("VerifyDisposableTestDB() error = %v", dbErr)
	}

	if migrateErr := db.MigrateUp(ctx, migratorPool, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); migrateErr != nil {
		t.Fatalf("MigrateUp() error = %v", migrateErr)
	}

	return testPools{
		migrator: migratorPool,
		app:      appPool,
		appURL:   config.Secret(appURL),
	}
}

// migrateDownTo rolls back one migration at a time until version is the latest applied one.
func migrateDownTo(ctx context.Context, t *testing.T, migrator *pgxpool.Pool, version int64) {
	t.Helper()
	for {
		var current int64
		if err := migrator.QueryRow(ctx, "SELECT max(version_id) FROM goose_db_version").Scan(&current); err != nil {
			t.Fatalf("read migration version: %v", err)
		}
		if current == version {
			return
		}
		if err := db.MigrateDown(ctx, migrator, migrations.FS); err != nil {
			t.Fatalf("MigrateDown(from %d, target %d) error = %v", current, version, err)
		}
	}
}

func mustNewID(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := db.NewID()
	if err != nil {
		t.Fatalf("db.NewID() error = %v", err)
	}
	return id
}

func syntheticSaltedHash(salt []byte, raw string) []byte {
	h := sha256.New()
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(raw))
	return h.Sum(nil)
}

func syntheticSHA256(seed string) []byte {
	sum := sha256.Sum256([]byte(seed))
	return sum[:]
}

func provisionTenant(ctx context.Context, t *testing.T, migratorPool *pgxpool.Pool, tenantID uuid.UUID, slug string) {
	t.Helper()
	if _, err := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "Tenant " + slug,
		Slug:   slug,
		Status: "active",
	}); err != nil {
		t.Fatalf("provisionTenant(%s) failed: %v", slug, err)
	}
}

// seedSource creates one active Stripe source. Unlike CreateAPIKey, it works on every schema version.
func seedSource(ctx context.Context, t *testing.T, appPool *pgxpool.Pool, tc db.TenantContext) uuid.UUID {
	t.Helper()
	sourceID := mustNewID(t)
	if err := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, err := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tc.TenantID,
			Environment:             string(tc.Environment),
			Name:                    "Stripe " + string(tc.Environment),
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_aes256gcm_ciphertext_bytes"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{"mode":"synthetic"}`),
		})
		return err
	}); err != nil {
		t.Fatalf("seedSource(%s, %s) failed: %v", tc.TenantID, tc.Environment, err)
	}
	return sourceID
}

func seedTenantEnvResources(
	ctx context.Context,
	t *testing.T,
	appPool *pgxpool.Pool,
	tenantID uuid.UUID,
	env db.Environment,
	prefixSuffix string,
) (sourceID, keyID uuid.UUID, keyPrefix string) {
	t.Helper()

	tc := db.TenantContext{TenantID: tenantID, Environment: env}
	sourceID = seedSource(ctx, t, appPool, tc)
	keyID = mustNewID(t)

	keyPrefix = "brz_test_" + prefixSuffix
	if env == db.EnvLive {
		keyPrefix = "brz_live_" + prefixSuffix
	}
	salt := []byte("0123456789abcdef")

	if err := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, keyErr := sqlcgen.New(tx).CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          keyID,
			TenantID:    tenantID,
			Environment: string(env),
			Name:        "Primary Key " + string(env),
			KeyPrefix:   keyPrefix,
			KeySalt:     salt,
			KeyHash:     syntheticSaltedHash(salt, "raw:"+keyPrefix),
			Scopes:      []string{"read", "ingest"},
		})
		return keyErr
	}); err != nil {
		t.Fatalf("seedTenantEnvResources(%s, %s) failed: %v", tenantID, env, err)
	}

	return sourceID, keyID, keyPrefix
}

// insertCanonicalEventForRaw records a canonical event that references an existing raw event.
func insertCanonicalEventForRaw(ctx context.Context, tx pgx.Tx, canonicalID, rawID uuid.UUID) error {
	tag, err := tx.Exec(ctx, `
		INSERT INTO public.canonical_events (
		  id, tenant_id, environment, source_id, raw_event_id, raw_event_created_at, provider,
		  provider_event_type, external_event_id, event_type, external_object_id, occurred_at, data
		)
		SELECT $1, tenant_id, environment, source_id, id, created_at, provider,
		  provider_event_type, external_event_id, 'payment.succeeded', 'pi_rls_test', created_at, '{}'::jsonb
		FROM public.raw_events
		WHERE id = $2
	`, canonicalID, rawID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("inserted %d canonical events for raw event %s, want 1", tag.RowsAffected(), rawID)
	}
	return nil
}

type deliverySeed struct {
	routeID, deliveryID, canonicalID uuid.UUID
}

// insertDelivery plans one delivery of seed.canonicalID on seed.routeID. A nil parentID makes it an original.
func insertDelivery(ctx context.Context, tx pgx.Tx, tc db.TenantContext, seed deliverySeed, parentID, batchID *uuid.UUID, actor, reason string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO public.deliveries (
		  id, tenant_id, environment, route_id, route_revision, canonical_event_id, raw_event_id, raw_event_created_at,
		  idempotency_key, max_attempts, parent_delivery_id, replay_batch_id, replay_actor, replay_reason
		)
		SELECT $1, $2, $3, $4, 1, id, raw_event_id, raw_event_created_at, $1::uuid::text, 3, $6, $7, $8, $9
		FROM public.canonical_events
		WHERE id = $5
	`, seed.deliveryID, tc.TenantID, string(tc.Environment), seed.routeID, seed.canonicalID, parentID, batchID, actor, reason)
	return err
}

// seedDeliveryRows inserts exactly one row into each delivery table for an existing canonical event.
func seedDeliveryRows(ctx context.Context, t *testing.T, appPool *pgxpool.Pool, tc db.TenantContext, canonicalID uuid.UUID) deliverySeed {
	t.Helper()
	seed := deliverySeed{routeID: mustNewID(t), deliveryID: mustNewID(t), canonicalID: canonicalID}
	revisionID, attemptID, dlqID := mustNewID(t), mustNewID(t), mustNewID(t)
	env := string(tc.Environment)

	if err := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(txCtx, `
			INSERT INTO public.routes (id, tenant_id, environment, name, destination_url, signing_secret_ciphertext)
			VALUES ($1, $2, $3, 'Billing', 'https://billing.example.test/hooks', 'synthetic_ciphertext')
		`, seed.routeID, tc.TenantID, env); err != nil {
			return fmt.Errorf("insert routes: %w", err)
		}
		if _, err := tx.Exec(txCtx, `
			INSERT INTO public.route_revisions (
			  id, tenant_id, environment, route_id, revision, destination_url, payload_mode, max_attempts, timeout_ms,
			  max_concurrency, rate_limit_per_sec, breaker_failure_threshold, breaker_cooldown_seconds
			) VALUES ($1, $2, $3, $4, 1, 'https://billing.example.test/hooks', 'canonical', 3, 10000, 10, 100, 5, 30)
		`, revisionID, tc.TenantID, env, seed.routeID); err != nil {
			return fmt.Errorf("insert route_revisions: %w", err)
		}
		if err := insertDelivery(txCtx, tx, tc, seed, nil, nil, "", ""); err != nil {
			return fmt.Errorf("insert deliveries: %w", err)
		}
		if _, err := tx.Exec(txCtx, `
			INSERT INTO public.delivery_attempts (
			  id, tenant_id, environment, delivery_id, route_id, route_revision, attempt_number, outcome, http_status, started_at, completed_at
			) VALUES ($1, $2, $3, $4, $5, 1, 1, 'failed', 503, now(), now())
		`, attemptID, tc.TenantID, env, seed.deliveryID, seed.routeID); err != nil {
			return fmt.Errorf("insert delivery_attempts: %w", err)
		}
		if _, err := tx.Exec(txCtx, `
			INSERT INTO public.dlq_entries (
			  id, tenant_id, environment, delivery_id, route_id, canonical_event_id, failure_reason, last_http_status, attempt_count
			) VALUES ($1, $2, $3, $4, $5, $6, 'attempts exhausted', 503, 1)
		`, dlqID, tc.TenantID, env, seed.deliveryID, seed.routeID, canonicalID); err != nil {
			return fmt.Errorf("insert dlq_entries: %w", err)
		}
		if _, err := tx.Exec(txCtx, `
			INSERT INTO public.route_breaker_state (tenant_id, environment, route_id) VALUES ($1, $2, $3)
		`, tc.TenantID, env, seed.routeID); err != nil {
			return fmt.Errorf("insert route_breaker_state: %w", err)
		}
		if _, err := tx.Exec(txCtx, `
			INSERT INTO public.route_breaker_leases (lease_token, tenant_id, environment, route_id, expires_at)
			VALUES ($1, $2, $3, $4, now() + interval '1 minute')
		`, mustNewID(t), tc.TenantID, env, seed.routeID); err != nil {
			return fmt.Errorf("insert route_breaker_leases: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("seedDeliveryRows(%s, %s) failed: %v", tc.TenantID, tc.Environment, err)
	}
	return seed
}

func TestRLSIntegration_ForceRLSAndMigrationRoundTrip(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	// 1. Verify runtime readiness succeeds when migrated, fails for non-app roles,
	// and fails when INSERT privilege is revoked even while SELECT remains granted.
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness(bronze_app) error = %v", err)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.migrator, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness(bronze_migrator) succeeded, want role error")
	}

	if _, revokeErr := pools.migrator.Exec(ctx, "REVOKE INSERT ON TABLE public.raw_events FROM bronze_app"); revokeErr != nil {
		t.Fatalf("REVOKE INSERT on raw_events: %v", revokeErr)
	}
	t.Cleanup(func() {
		if _, restoreErr := pools.migrator.Exec(context.WithoutCancel(ctx), "GRANT SELECT, INSERT ON TABLE public.raw_events TO bronze_app"); restoreErr != nil {
			t.Logf("cleanup restore INSERT on raw_events: %v", restoreErr)
		}
	})
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness() succeeded with revoked INSERT privilege on public.raw_events, want error")
	}
	if _, grantErr := pools.migrator.Exec(ctx, "GRANT INSERT ON TABLE public.raw_events TO bronze_app"); grantErr != nil {
		t.Fatalf("restore INSERT on raw_events: %v", grantErr)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness() after restoring INSERT error = %v", err)
	}

	// Verify readiness also fails when River UPDATE or sequence USAGE privileges are revoked.
	if _, revokeErr := pools.migrator.Exec(ctx, "REVOKE UPDATE ON TABLE river.river_job FROM bronze_app"); revokeErr != nil {
		t.Fatalf("REVOKE UPDATE on river.river_job: %v", revokeErr)
	}
	t.Cleanup(func() {
		if _, restoreErr := pools.migrator.Exec(context.WithoutCancel(ctx), "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE river.river_job TO bronze_app"); restoreErr != nil {
			t.Logf("cleanup restore river.river_job grants: %v", restoreErr)
		}
	})
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness() succeeded with revoked UPDATE on river.river_job, want error")
	}
	if _, grantErr := pools.migrator.Exec(ctx, "GRANT UPDATE ON TABLE river.river_job TO bronze_app"); grantErr != nil {
		t.Fatalf("restore UPDATE on river.river_job: %v", grantErr)
	}

	// River deletes finished jobs and maintains its leader row, so those privileges are required too.
	t.Cleanup(func() {
		if _, restoreErr := pools.migrator.Exec(context.WithoutCancel(ctx), "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE river.river_leader TO bronze_app"); restoreErr != nil {
			t.Logf("cleanup restore river.river_leader grants: %v", restoreErr)
		}
	})
	for _, grant := range []string{"DELETE ON TABLE river.river_job", "UPDATE ON TABLE river.river_leader"} {
		if _, revokeErr := pools.migrator.Exec(ctx, "REVOKE "+grant+" FROM bronze_app"); revokeErr != nil {
			t.Fatalf("REVOKE %s: %v", grant, revokeErr)
		}
		if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
			t.Fatalf("VerifyRuntimeReadiness() succeeded with revoked %s, want error", grant)
		}
		if _, grantErr := pools.migrator.Exec(ctx, "GRANT "+grant+" TO bronze_app"); grantErr != nil {
			t.Fatalf("restore %s: %v", grant, grantErr)
		}
		if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
			t.Fatalf("VerifyRuntimeReadiness() after restoring %s error = %v", grant, err)
		}
	}

	if _, revokeErr := pools.migrator.Exec(ctx, "REVOKE USAGE ON SEQUENCE river.river_job_id_seq FROM bronze_app"); revokeErr != nil {
		t.Fatalf("REVOKE USAGE on river.river_job_id_seq: %v", revokeErr)
	}
	t.Cleanup(func() {
		if _, restoreErr := pools.migrator.Exec(context.WithoutCancel(ctx), "GRANT USAGE, SELECT ON SEQUENCE river.river_job_id_seq TO bronze_app"); restoreErr != nil {
			t.Logf("cleanup restore river.river_job_id_seq grants: %v", restoreErr)
		}
	})
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness() succeeded with revoked USAGE on river.river_job_id_seq, want error")
	}
	if _, grantErr := pools.migrator.Exec(ctx, "GRANT USAGE, SELECT ON SEQUENCE river.river_job_id_seq TO bronze_app"); grantErr != nil {
		t.Fatalf("restore USAGE on river.river_job_id_seq: %v", grantErr)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness() after restoring River grants error = %v", err)
	}

	// Every privilege on these tables is required, so readiness must fail when any single one is missing.
	for _, table := range slices.Concat([]string{"api_keys", "sources"}, deliveryTables) {
		grants := "SELECT, INSERT, UPDATE"
		switch {
		case slices.Contains(appendOnlyDeliveryTables, table):
			grants = "SELECT, INSERT"
		case table == "route_breaker_leases":
			grants = "SELECT, INSERT, DELETE"
		}
		t.Cleanup(func() {
			if _, restoreErr := pools.migrator.Exec(context.WithoutCancel(ctx), "GRANT "+grants+" ON TABLE public."+table+" TO bronze_app"); restoreErr != nil {
				t.Logf("cleanup restore public.%s grants: %v", table, restoreErr)
			}
		})
		for privilege := range strings.SplitSeq(grants, ", ") {
			if _, revokeErr := pools.migrator.Exec(ctx, "REVOKE "+privilege+" ON TABLE public."+table+" FROM bronze_app"); revokeErr != nil {
				t.Fatalf("REVOKE %s on %s: %v", privilege, table, revokeErr)
			}
			if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
				t.Fatalf("VerifyRuntimeReadiness() succeeded with revoked %s on public.%s, want error", privilege, table)
			}
			if _, grantErr := pools.migrator.Exec(ctx, "GRANT "+privilege+" ON TABLE public."+table+" TO bronze_app"); grantErr != nil {
				t.Fatalf("restore %s on %s: %v", privilege, table, grantErr)
			}
		}
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness() after restoring table grants error = %v", err)
	}

	// 2. Round-trip migration 4 (latest -> 3 -> latest): its rollback removes only the delivery tables,
	// readiness fails closed without them and re-applying restores every privilege.
	countTables := func(tables []string) int {
		t.Helper()
		var count int
		if err := pools.migrator.QueryRow(ctx,
			"SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY($1)", tables,
		).Scan(&count); err != nil {
			t.Fatalf("count tables: %v", err)
		}
		return count
	}
	migrateDownTo(ctx, t, pools.migrator, 3)
	if got := countTables(deliveryTables); got != 0 {
		t.Fatalf("delivery tables after rollback to 3 = %d, want 0", got)
	}
	if got := countTables(ledgerTables); got != len(ledgerTables) {
		t.Fatalf("ledger tables after rollback to 3 = %d, want %d", got, len(ledgerTables))
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness() succeeded after rolling back migration 4, want error")
	}
	if err := db.MigrateUp(ctx, pools.migrator, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); err != nil {
		t.Fatalf("MigrateUp(3->latest) error = %v", err)
	}
	if got := countTables(deliveryTables); got != len(deliveryTables) {
		t.Fatalf("delivery tables after MigrateUp(3->latest) = %d, want %d", got, len(deliveryTables))
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness() after MigrateUp(3->latest) error = %v", err)
	}

	// Roll back to migration 2 and verify readiness fails closed when the v0.2.0 tables
	// are absent, then verify concurrent MigrateDown serialization across 2 -> 1 and refusal on
	// 1 -> 0 without AllowDestructive.
	migrateDownTo(ctx, t, pools.migrator, 2)
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness() succeeded after rolling back migration 3, want error")
	}
	// The rollback must restore a split function that works without canonical_events.
	if _, err := pools.migrator.Exec(ctx, "SELECT public.split_raw_events_default_partition($1)", time.Date(2019, time.January, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("split_raw_events_default_partition() after rollback to 2 error = %v", err)
	}

	var (
		wg      sync.WaitGroup
		errCh   = make(chan error, 2)
		startCh = make(chan struct{})
	)
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			<-startCh
			errCh <- db.MigrateDown(ctx, pools.migrator, migrations.FS)
		}()
	}
	close(startCh)
	wg.Wait()
	close(errCh)

	var okCount, refusedCount int
	for downErr := range errCh {
		switch {
		case downErr == nil:
			okCount++
		case errors.Is(downErr, db.ErrDestructiveRollbackRefused):
			refusedCount++
		default:
			t.Fatalf("unexpected concurrent MigrateDown error: %v", downErr)
		}
	}
	if okCount != 1 || refusedCount != 1 {
		t.Fatalf("concurrent MigrateDown outcomes = (ok=%d, refused=%d), want (1, 1)", okCount, refusedCount)
	}

	// 3. Populated multi-tenant upgrade (1 -> 2) and downgrade (2 -> 1) MUST preserve 100% of receipts.
	migTenantA := mustNewID(t)
	migTenantB := mustNewID(t)
	provisionTenant(ctx, t, pools.migrator, migTenantA, "mig-a-"+migTenantA.String()[24:])
	provisionTenant(ctx, t, pools.migrator, migTenantB, "mig-b-"+migTenantB.String()[24:])
	srcA := seedSource(ctx, t, pools.app, db.TenantContext{TenantID: migTenantA, Environment: db.EnvLive})
	srcB := seedSource(ctx, t, pools.app, db.TenantContext{TenantID: migTenantB, Environment: db.EnvSandbox})

	type seededReceipt struct {
		tc      db.TenantContext
		source  uuid.UUID
		rawID   uuid.UUID
		extID   string
		ts      time.Time
		payload []byte
	}
	receipts := []seededReceipt{
		{
			tc:      db.TenantContext{TenantID: migTenantA, Environment: db.EnvLive},
			source:  srcA,
			rawID:   mustNewID(t),
			extID:   "evt_mig_preserve_a1",
			ts:      time.Date(2026, time.January, 10, 8, 0, 0, 0, time.UTC),
			payload: []byte(`{"id":"evt_mig_preserve_a1","amount_minor":2450,"currency":"USD"}`),
		},
		{
			tc:      db.TenantContext{TenantID: migTenantB, Environment: db.EnvSandbox},
			source:  srcB,
			rawID:   mustNewID(t),
			extID:   "evt_mig_preserve_b1",
			ts:      time.Date(2026, time.February, 14, 16, 30, 0, 0, time.UTC),
			payload: []byte(`{"id":"evt_mig_preserve_b1","amount_minor":500,"currency":"USD"}`),
		},
	}
	for _, r := range receipts {
		if txErr := db.WithTenantTx(ctx, pools.app, r.tc, func(txCtx context.Context, tx pgx.Tx) error {
			q := sqlcgen.New(tx)
			if _, err := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
				TenantID:        r.tc.TenantID,
				Environment:     string(r.tc.Environment),
				SourceID:        r.source,
				ExternalEventID: r.extID,
				RawEventID:      r.rawID,
			}); err != nil {
				return err
			}
			_, err := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
				ID:                r.rawID,
				CreatedAt:         r.ts,
				TenantID:          r.tc.TenantID,
				Environment:       string(r.tc.Environment),
				SourceID:          r.source,
				ExternalEventID:   r.extID,
				Provider:          "stripe",
				ProviderEventType: "charge.succeeded",
				Headers:           []byte(`{}`),
				Payload:           r.payload,
				PayloadSha256:     syntheticSHA256(string(r.payload)),
				ContentType:       "application/json",
				RequestID:         "01950000-0000-7000-8000-000000000001",
			})
			return err
		}); txErr != nil {
			t.Fatalf("seed pre-migration receipt %s failed: %v", r.extID, txErr)
		}
	}

	assertReceiptsPreserved := func(stage string) {
		t.Helper()
		for _, r := range receipts {
			if txErr := db.WithTenantTx(ctx, pools.app, r.tc, func(txCtx context.Context, tx pgx.Tx) error {
				got, err := sqlcgen.New(tx).GetRawEventByID(txCtx, r.rawID)
				if err != nil {
					return fmt.Errorf("%s: missing receipt %s: %w", stage, r.extID, err)
				}
				if !bytes.Equal(got.Payload, r.payload) {
					return fmt.Errorf("%s: receipt %s payload mismatch", stage, r.extID)
				}
				return nil
			}); txErr != nil {
				t.Fatal(txErr)
			}
		}
	}

	// Upgrade populated schema from 1 to latest and verify all multi-tenant receipts survive into monthly partitions.
	if err := db.MigrateUp(ctx, pools.migrator, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); err != nil {
		t.Fatalf("MigrateUp(populated 1->latest) error = %v", err)
	}
	assertReceiptsPreserved("after populated upgrade 1->latest")

	// Downgrade populated schema from latest to 1 and verify all multi-tenant receipts survive unpartitioned.
	migrateDownTo(ctx, t, pools.migrator, 1)
	assertReceiptsPreserved("after populated downgrade to 1")

	// 4. Explicitly opt in to destructive rollback of migration 1, verify readiness fails closed, then MigrateUp.
	if err := db.MigrateDownWithOptions(ctx, pools.migrator, migrations.FS, db.MigrateDownOptions{AllowDestructive: true}); err != nil {
		t.Fatalf("MigrateDownWithOptions(1->0 AllowDestructive) error = %v", err)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil {
		t.Fatal("VerifyRuntimeReadiness() succeeded on empty schema after migration 1 rollback, want error")
	}
	if err := db.MigrateUp(ctx, pools.migrator, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); err != nil {
		t.Fatalf("MigrateUp() after down error = %v", err)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness() after re-migrate error = %v", err)
	}

	for _, table := range append([]string{"raw_events_default"}, tenantTables...) {
		var rlsEnabled, rlsForced bool
		if err := pools.migrator.QueryRow(ctx, `
			SELECT c.relrowsecurity, c.relforcerowsecurity
			FROM pg_class c
			INNER JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public' AND c.relname = $1
		`, table).Scan(&rlsEnabled, &rlsForced); err != nil {
			t.Fatalf("inspect RLS flags for %s: %v", table, err)
		}
		if !rlsEnabled || !rlsForced {
			t.Fatalf("table %s RLS flags = (enabled=%v, forced=%v), want (true, true)", table, rlsEnabled, rlsForced)
		}
	}

	// Verify public.raw_events is range-partitioned with >= 14 partitions (default + current + 12 months ahead)
	// and that EVERY child partition has ENABLE + FORCE ROW LEVEL SECURITY enabled.
	var relKind string
	if err := pools.migrator.QueryRow(ctx, `
		SELECT c.relkind::text
		FROM pg_class c
		INNER JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relname = 'raw_events'
	`).Scan(&relKind); err != nil {
		t.Fatalf("inspect raw_events relkind: %v", err)
	}
	if relKind != "p" {
		t.Fatalf("raw_events relkind = %q, want 'p' (partitioned table)", relKind)
	}

	var childCount, unforcedChildCount int
	if err := pools.migrator.QueryRow(ctx, `
		SELECT
		  count(*),
		  count(*) FILTER (WHERE NOT (c.relrowsecurity AND c.relforcerowsecurity))
		FROM pg_inherits i
		INNER JOIN pg_class p ON p.oid = i.inhparent
		INNER JOIN pg_class c ON c.oid = i.inhrelid
		INNER JOIN pg_namespace n ON n.oid = p.relnamespace
		WHERE n.nspname = 'public' AND p.relname = 'raw_events'
	`).Scan(&childCount, &unforcedChildCount); err != nil {
		t.Fatalf("inspect raw_events child partitions: %v", err)
	}
	if childCount < 14 {
		t.Fatalf("raw_events child partition count = %d, want >= 14 (default + current + 12 future months)", childCount)
	}
	if unforcedChildCount != 0 {
		t.Fatalf("raw_events child partitions missing FORCE ROW LEVEL SECURITY = %d, want 0", unforcedChildCount)
	}

	// Verify River schema tables are isolated from tenant RLS.
	var riverRLSEnabled bool
	if err := pools.migrator.QueryRow(ctx, `
		SELECT c.relrowsecurity
		FROM pg_class c
		INNER JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'river' AND c.relname = 'river_job'
	`).Scan(&riverRLSEnabled); err != nil {
		t.Fatalf("inspect river.river_job RLS flag: %v", err)
	}
	if riverRLSEnabled {
		t.Fatal("river.river_job must not have tenant RLS enabled")
	}
}

func TestRLSIntegration_AccessScopesMigration(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantA, tenantB := mustNewID(t), mustNewID(t)
	provisionTenant(ctx, t, pools.migrator, tenantA, "scopes-a-"+tenantA.String()[24:])
	provisionTenant(ctx, t, pools.migrator, tenantB, "scopes-b-"+tenantB.String()[24:])
	live := db.TenantContext{TenantID: tenantA, Environment: db.EnvLive}

	insertKey := func(conn sqlcgen.DBTX, tc db.TenantContext, createdBy *uuid.UUID, scopes ...string) (uuid.UUID, error) {
		t.Helper()
		id := mustNewID(t)
		prefix := "brz_test_" + id.String()[24:]
		if tc.Environment == db.EnvLive {
			prefix = "brz_live_" + id.String()[24:]
		}
		salt := []byte("0123456789abcdef")
		_, err := sqlcgen.New(conn).CreateAPIKey(ctx, sqlcgen.CreateAPIKeyParams{
			ID:             id,
			TenantID:       tc.TenantID,
			Environment:    string(tc.Environment),
			Name:           "Scopes key",
			KeyPrefix:      prefix,
			KeySalt:        salt,
			KeyHash:        syntheticSaltedHash(salt, "raw:"+prefix),
			Scopes:         scopes,
			CreatedByKeyID: createdBy,
		})
		return id, err
	}
	insertKeyAsApp := func(tc db.TenantContext, createdBy *uuid.UUID, scopes ...string) (id uuid.UUID, err error) {
		t.Helper()
		err = db.WithTenantTx(ctx, pools.app, tc, func(_ context.Context, tx pgx.Tx) error {
			var insErr error
			id, insErr = insertKey(tx, tc, createdBy, scopes...)
			return insErr
		})
		return id, err
	}

	// The migrator may only insert keys that no other key created.
	adminKey, err := insertKey(pools.migrator, live, nil, db.ScopeAdmin, db.ScopePayload)
	if err != nil {
		t.Fatalf("migrator insert without creator error = %v", err)
	}
	_, err = insertKey(pools.migrator, live, &adminKey, db.ScopeRead)
	assertPGErrorCode(t, err, "42501", "migrator insert with creator")
	for _, stmt := range []string{
		"UPDATE public.api_keys SET name = 'changed' WHERE id = $1",
		"DELETE FROM public.api_keys WHERE id = $1",
	} {
		tag, execErr := pools.migrator.Exec(ctx, stmt, adminKey)
		if execErr != nil || tag.RowsAffected() != 0 {
			t.Fatalf("migrator %q = (%d rows, %v), want (0, nil)", stmt, tag.RowsAffected(), execErr)
		}
	}

	// A creator must be in the same tenant and environment.
	payloadKey, err := insertKeyAsApp(live, &adminKey, db.ScopePayload)
	if err != nil {
		t.Fatalf("app insert with creator error = %v", err)
	}
	for _, other := range []db.TenantContext{
		{TenantID: tenantB, Environment: db.EnvLive},
		{TenantID: tenantA, Environment: db.EnvSandbox},
	} {
		creator, insErr := insertKeyAsApp(other, nil, db.ScopeAdmin)
		if insErr != nil {
			t.Fatalf("insert creator in %+v error = %v", other, insErr)
		}
		_, insErr = insertKeyAsApp(live, &creator, db.ScopeRead)
		assertPGErrorCode(t, insErr, "23503", fmt.Sprintf("app insert with creator in %+v", other))
	}
	_, err = insertKeyAsApp(live, nil, "root")
	assertPGErrorCode(t, err, "23514", "app insert with unknown scope")

	assertKey := func(stage string, id uuid.UUID, wantScope string, wantRevoked bool) {
		t.Helper()
		var (
			scopes  []string
			revoked bool
		)
		if qErr := pools.migrator.QueryRow(ctx,
			"SELECT scopes, revoked_at IS NOT NULL FROM public.api_keys WHERE id = $1", id,
		).Scan(&scopes, &revoked); qErr != nil {
			t.Fatalf("%s: read key %s: %v", stage, id, qErr)
		}
		if !slices.Equal(scopes, []string{wantScope}) || revoked != wantRevoked {
			t.Fatalf("%s: key = (scopes=%v, revoked=%t), want ([%s], %t)", stage, scopes, revoked, wantScope, wantRevoked)
		}
	}

	// The old constraint rejects payload, so the rollback strips it and revokes keys that held nothing else.
	migrateDownTo(ctx, t, pools.migrator, 4)
	assertKey("after rollback", adminKey, db.ScopeAdmin, false)
	assertKey("after rollback", payloadKey, db.ScopeRead, true)
	var rlsForced bool
	if err := pools.migrator.QueryRow(ctx,
		"SELECT relforcerowsecurity FROM pg_class WHERE oid = 'public.api_keys'::regclass",
	).Scan(&rlsForced); err != nil || !rlsForced {
		t.Fatalf("api_keys relforcerowsecurity after rollback = (%t, %v), want (true, nil)", rlsForced, err)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err == nil || !strings.Contains(err.Error(), "public.api_keys") {
		t.Fatalf("VerifyRuntimeReadiness() after rollback err = %v, want public.api_keys error", err)
	}

	if err := db.MigrateUp(ctx, pools.migrator, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); err != nil {
		t.Fatalf("MigrateUp() after rollback error = %v", err)
	}
	if err := db.VerifyRuntimeReadiness(ctx, pools.app, db.DefaultRiverSchema); err != nil {
		t.Fatalf("VerifyRuntimeReadiness() after re-migrate error = %v", err)
	}
	assertKey("after re-migrate", payloadKey, db.ScopeRead, true)
}

func TestRLSIntegration_FailClosedCrossTenantAndCrossEnv(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantA := mustNewID(t)
	tenantB := mustNewID(t)
	slugA := "tenant-a-" + tenantA.String()[24:]
	slugB := "tenant-b-" + tenantB.String()[24:]

	provisionTenant(ctx, t, pools.migrator, tenantA, slugA)
	provisionTenant(ctx, t, pools.migrator, tenantB, slugB)

	sourceALive, keyALive, _ := seedTenantEnvResources(ctx, t, pools.app, tenantA, db.EnvLive, "aaaa")
	sourceASandbox, keyASandbox, _ := seedTenantEnvResources(ctx, t, pools.app, tenantA, db.EnvSandbox, "bbbb")
	sourceBLive, keyBLive, _ := seedTenantEnvResources(ctx, t, pools.app, tenantB, db.EnvLive, "cccc")

	insertEvent := func(tenantID uuid.UUID, env db.Environment, sourceID uuid.UUID, extID string) uuid.UUID {
		rawID := mustNewID(t)
		tc := db.TenantContext{TenantID: tenantID, Environment: env}
		payload := []byte(`{"id":"` + extID + `","amount_minor":1999,"currency":"USD"}`)
		if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
			q := sqlcgen.New(tx)
			if _, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
				TenantID:        tenantID,
				Environment:     string(env),
				SourceID:        sourceID,
				ExternalEventID: extID,
				RawEventID:      rawID,
			}); dedupErr != nil {
				return dedupErr
			}
			_, insertErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
				ID:                rawID,
				CreatedAt:         time.Now().UTC(),
				TenantID:          tenantID,
				Environment:       string(env),
				SourceID:          sourceID,
				ExternalEventID:   extID,
				Provider:          "stripe",
				ProviderEventType: "payment_intent.succeeded",
				Headers:           []byte(`{"content-type":"application/json"}`),
				Payload:           payload,
				PayloadSha256:     syntheticSHA256(string(payload)),
				ContentType:       "application/json",
				RequestID:         "req-rls-test",
			})
			return insertErr
		}); txErr != nil {
			t.Fatalf("insertEvent(%s, %s) failed: %v", tenantID, env, txErr)
		}
		return rawID
	}

	eventALive := insertEvent(tenantA, db.EnvLive, sourceALive, "evt_a_live_001")
	eventASandbox := insertEvent(tenantA, db.EnvSandbox, sourceASandbox, "evt_a_sandbox_001")
	eventBLive := insertEvent(tenantB, db.EnvLive, sourceBLive, "evt_b_live_001")

	// Seed one canonical event, ledger entry and transaction per scope. All three scopes share a
	// movement_key, which proves movement uniqueness never crosses a tenant, environment or source.
	const insertLedgerEntrySQL = `
		INSERT INTO public.ledger_entries (
		  id, tenant_id, environment, source_id, canonical_event_id, external_object_id,
		  entry_type, direction, amount_minor, currency, status, occurred_at, movement_key
		) VALUES ($1, $2, $3, $4, $5, 'pi_rls_test', 'settlement', 'credit', 1999, 'USD', 'settled', now(), 'settlement:pi_rls_test')`
	ledgerScopes := []struct {
		tc       db.TenantContext
		sourceID uuid.UUID
		rawID    uuid.UUID
	}{
		{tc: db.TenantContext{TenantID: tenantA, Environment: db.EnvLive}, sourceID: sourceALive, rawID: eventALive},
		{tc: db.TenantContext{TenantID: tenantA, Environment: db.EnvSandbox}, sourceID: sourceASandbox, rawID: eventASandbox},
		{tc: db.TenantContext{TenantID: tenantB, Environment: db.EnvLive}, sourceID: sourceBLive, rawID: eventBLive},
	}
	deliverySeeds := make([]deliverySeed, 0, len(ledgerScopes))
	for _, scope := range ledgerScopes {
		canonicalID := mustNewID(t)
		if txErr := db.WithTenantTx(ctx, pools.app, scope.tc, func(txCtx context.Context, tx pgx.Tx) error {
			if err := insertCanonicalEventForRaw(txCtx, tx, canonicalID, scope.rawID); err != nil {
				return fmt.Errorf("insert canonical_events: %w", err)
			}
			if _, err := tx.Exec(txCtx, insertLedgerEntrySQL, mustNewID(t), scope.tc.TenantID, string(scope.tc.Environment), scope.sourceID, canonicalID); err != nil {
				return fmt.Errorf("insert ledger_entries: %w", err)
			}
			_, err := tx.Exec(txCtx, `
				INSERT INTO public.transactions (
				  id, tenant_id, environment, source_id, provider, external_object_id, direction,
				  amount_minor, currency, status, last_canonical_event_id, first_occurred_at, last_occurred_at
				) VALUES ($1, $2, $3, $4, 'stripe', 'pi_rls_test', 'credit', 1999, 'USD', 'settled', $5, now(), now())
			`, mustNewID(t), scope.tc.TenantID, string(scope.tc.Environment), scope.sourceID, canonicalID)
			return err
		}); txErr != nil {
			t.Fatalf("seed ledger rows for %s/%s failed: %v", scope.tc.TenantID, scope.tc.Environment, txErr)
		}

		duplicateErr := db.WithTenantTx(ctx, pools.app, scope.tc, func(txCtx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(txCtx, insertLedgerEntrySQL, mustNewID(t), scope.tc.TenantID, string(scope.tc.Environment), scope.sourceID, canonicalID)
			return err
		})
		assertPGErrorCode(t, duplicateErr, "23505", "duplicate movement_key within one source")

		deliverySeeds = append(deliverySeeds, seedDeliveryRows(ctx, t, pools.app, scope.tc, canonicalID))
	}

	// 1. Fail-closed on unset context across all 14 tables (SELECT = 0, INSERT rejected).
	for _, table := range tenantTables {
		var count int
		if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&count); scanErr != nil {
			t.Fatalf("unset-context SELECT on %s returned error: %v", table, scanErr)
		}
		if count != 0 {
			t.Fatalf("unset-context SELECT on %s returned %d rows, want 0 (fail-closed)", table, count)
		}
	}

	_, unsetInsertErr := sqlcgen.New(pools.app).CreateSource(ctx, sqlcgen.CreateSourceParams{
		ID:                      mustNewID(t),
		TenantID:                tenantA,
		Environment:             string(db.EnvLive),
		Name:                    "Unset Context Source",
		Provider:                "stripe",
		Status:                  "active",
		SigningSecretCiphertext: []byte("synthetic_ciphertext"),
		KeyVersion:              1,
		ReplayWindowSeconds:     300,
		Config:                  []byte(`{}`),
	})
	assertPGErrorCode(t, unsetInsertErr, "42501", "unset-context INSERT into sources")

	// 2. Fail-closed on empty-string reset context (simulating PgBouncer RESET) and invalid app.environment.
	for _, tcCase := range []struct {
		name string
		tid  string
		env  string
	}{
		{name: "empty strings", tid: "", env: ""},
		{name: "invalid environment", tid: tenantA.String(), env: "staging"},
	} {
		t.Run(tcCase.name, func(t *testing.T) {
			checkTx, txErr := pools.app.Begin(ctx)
			if txErr != nil {
				t.Fatalf("begin %s tx: %v", tcCase.name, txErr)
			}
			defer func() {
				if rbErr := checkTx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
					t.Errorf("rollback %s tx: %v", tcCase.name, rbErr)
				}
			}()
			if _, execErr := checkTx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true), set_config('app.environment', $2, true)", tcCase.tid, tcCase.env); execErr != nil {
				t.Fatalf("%s set_config: %v", tcCase.name, execErr)
			}
			for _, table := range tenantTables {
				var count int
				if scanErr := checkTx.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&count); scanErr != nil {
					t.Fatalf("%s SELECT on %s returned error: %v", tcCase.name, table, scanErr)
				}
				if count != 0 {
					t.Fatalf("%s SELECT on %s returned %d rows, want 0", tcCase.name, table, count)
				}
			}
		})
	}

	// 3. Cross-tenant & cross-env isolation across all 14 tables. Each scope was seeded with exactly
	// one row per ledger and delivery table, so any other count means a leak or a hidden own row.
	for _, scope := range ledgerScopes {
		if txErr := db.WithTenantTx(ctx, pools.app, scope.tc, func(txCtx context.Context, tx pgx.Tx) error {
			for _, table := range slices.Concat(ledgerTables, deliveryTables) {
				var visible, own int
				if err := tx.QueryRow(txCtx,
					"SELECT count(*), count(*) FILTER (WHERE tenant_id = $1 AND environment = $2) FROM public."+table,
					scope.tc.TenantID, string(scope.tc.Environment),
				).Scan(&visible, &own); err != nil {
					return fmt.Errorf("count %s: %w", table, err)
				}
				if visible != 1 || own != 1 {
					return fmt.Errorf("%s rows (visible, own) = (%d, %d), want (1, 1)", table, visible, own)
				}
			}
			// An unfiltered UPDATE must reach only the row of the current scope.
			for _, table := range mutableDeliveryTables {
				tag, err := tx.Exec(txCtx, "UPDATE public."+table+" SET updated_at = now()")
				if err != nil {
					return fmt.Errorf("update %s: %w", table, err)
				}
				if tag.RowsAffected() != 1 {
					return fmt.Errorf("unfiltered UPDATE on %s affected %d rows, want 1", table, tag.RowsAffected())
				}
			}
			return nil
		}); txErr != nil {
			t.Fatalf("row isolation for %s/%s failed: %v", scope.tc.TenantID, scope.tc.Environment, txErr)
		}
	}

	tcALive := db.TenantContext{TenantID: tenantA, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		if _, qErr := q.GetTenantByID(txCtx, tenantB); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A saw Tenant B: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetSourceByID(txCtx, sourceBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B source: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetSourceByID(txCtx, sourceASandbox); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) source: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetAPIKeyByID(txCtx, keyBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B key: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetAPIKeyByID(txCtx, keyASandbox); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) key: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventByID(txCtx, eventBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B raw event: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventByID(txCtx, eventASandbox); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) raw event: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventDedup(txCtx, sqlcgen.GetRawEventDedupParams{
			TenantID:        tenantB,
			SourceID:        sourceBLive,
			ExternalEventID: "evt_b_live_001",
		}); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant B raw_event_dedup: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.GetRawEventDedup(txCtx, sqlcgen.GetRawEventDedupParams{
			TenantID:        tenantA,
			SourceID:        sourceASandbox,
			ExternalEventID: "evt_a_sandbox_001",
		}); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (live) saw Tenant A (sandbox) raw_event_dedup: err=%v, want ErrNoRows", qErr)
		}

		// Verify Tenant A (live) DOES see its own rows.
		if gotTenant, qErr := q.GetTenantByID(txCtx, tenantA); qErr != nil || gotTenant.ID != tenantA {
			t.Fatalf("Tenant A failed to read own tenant: got=%+v err=%v", gotTenant, qErr)
		}
		gotEvent, qErr := q.GetRawEventByID(txCtx, eventALive)
		if qErr != nil || gotEvent.ID != eventALive || gotEvent.SourceID != sourceALive {
			t.Fatalf("Tenant A (live) own event = (%+v, %v)", gotEvent, qErr)
		}

		// Cross-tenant mutation attempts must affect 0 rows.
		if _, qErr := q.RevokeAPIKey(txCtx, keyBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A revoked Tenant B key: err=%v, want ErrNoRows", qErr)
		}
		if _, qErr := q.ClearSecondarySourceSecret(txCtx, sourceBLive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A cleared Tenant B secondary source secret: err=%v, want ErrNoRows", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("Tenant A live assertions failed: %v", txErr)
	}

	// 4. Sandbox session must NOT mutate public.tenants.
	tcASandbox := db.TenantContext{TenantID: tenantA, Environment: db.EnvSandbox}
	tenantUpdateErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "UPDATE public.tenants SET status = 'suspended' WHERE id = $1", tenantA)
		return execErr
	})
	assertPGErrorCode(t, tenantUpdateErr, "42501", "sandbox UPDATE public.tenants as bronze_app")

	tenantInsertErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).CreateTenant(txCtx, sqlcgen.CreateTenantParams{
			ID:     mustNewID(t),
			Name:   "Rogue Tenant",
			Slug:   "rogue-tenant-001",
			Status: "active",
		})
		return insertErr
	})
	assertPGErrorCode(t, tenantInsertErr, "42501", "INSERT public.tenants as bronze_app")

	// 5. Cross-tenant & cross-environment INSERT spoofs fail with 42501.
	spoofTenantErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      mustNewID(t),
			TenantID:                tenantB,
			Environment:             string(db.EnvLive),
			Name:                    "Spoofed Source",
			Provider:                "stripe",
			Status:                  "active",
			SigningSecretCiphertext: []byte("synthetic_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return insertErr
	})
	assertPGErrorCode(t, spoofTenantErr, "42501", "cross-tenant INSERT sources")

	spoofEnvDedupErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		_, insertErr := sqlcgen.New(tx).InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantA,
			Environment:     string(db.EnvLive),
			SourceID:        sourceALive,
			ExternalEventID: "evt_spoof_env_001",
			RawEventID:      mustNewID(t),
		})
		return insertErr
	})
	assertPGErrorCode(t, spoofEnvDedupErr, "42501", "cross-env INSERT raw_event_dedup")

	// Copy each delivery row under a foreign tenant or environment: WITH CHECK must reject all six tables.
	for _, spoof := range []db.TenantContext{
		{TenantID: tenantB, Environment: db.EnvLive},
		{TenantID: tenantA, Environment: db.EnvSandbox},
	} {
		for _, table := range deliveryTables {
			spoofErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
				_, execErr := tx.Exec(txCtx, `
					INSERT INTO public.`+table+`
					SELECT (jsonb_populate_record(r, jsonb_build_object('tenant_id', $1::uuid, 'environment', $2::text))).*
					FROM public.`+table+` r
				`, spoof.TenantID, string(spoof.Environment))
				return execErr
			})
			assertPGErrorCode(t, spoofErr, "42501", fmt.Sprintf("INSERT %s spoofing %s/%s", table, spoof.TenantID, spoof.Environment))
		}
	}

	// A delivery may not reference a route from another tenant or environment.
	for i, foreign := range deliverySeeds[1:] {
		fkErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
			return insertDelivery(txCtx, tx, tcALive, deliverySeed{
				routeID: foreign.routeID, deliveryID: mustNewID(t), canonicalID: deliverySeeds[0].canonicalID,
			}, nil, nil, "", "")
		})
		assertPGErrorCode(t, fkErr, "23503", fmt.Sprintf("delivery referencing foreign route %d", i))
	}

	// 6. bronze_app must have no DELETE privilege on immutable/history tables and no UPDATE
	// privilege on append-only or lease tables.
	for _, table := range append([]string{"canonical_events", "ledger_entries", "route_breaker_leases"}, appendOnlyDeliveryTables...) {
		updErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
			_, execErr := tx.Exec(txCtx, "UPDATE public."+table+" SET created_at = now()")
			return execErr
		})
		assertPGErrorCode(t, updErr, "42501", "UPDATE public."+table+" as bronze_app")
	}
	for _, table := range tenantTables {
		if table == "route_breaker_leases" {
			continue // breaker leases are explicitly deleted on Release (still RLS-isolated per tenant/env)
		}
		delErr := db.WithTenantTx(ctx, pools.app, tcALive, func(txCtx context.Context, tx pgx.Tx) error {
			_, execErr := tx.Exec(txCtx, "DELETE FROM public."+table)
			return execErr
		})
		assertPGErrorCode(t, delErr, "42501", "DELETE public."+table+" as bronze_app")
	}

	// The table owner is stopped by triggers instead of grants.
	for _, table := range appendOnlyDeliveryTables {
		_, ownerUpdErr := pools.migrator.Exec(ctx, "UPDATE public."+table+" SET created_at = now()")
		assertPGErrorCode(t, ownerUpdErr, "55000", "UPDATE public."+table+" as bronze_migrator")
	}
	for _, table := range []string{"routes", "route_revisions", "deliveries", "delivery_attempts", "dlq_entries"} {
		_, ownerDelErr := pools.migrator.Exec(ctx, "DELETE FROM public."+table)
		assertPGErrorCode(t, ownerDelErr, "55000", "DELETE public."+table+" as bronze_migrator")
		_, ownerTruncErr := pools.migrator.Exec(ctx, "TRUNCATE public."+table+" CASCADE")
		assertPGErrorCode(t, ownerTruncErr, "55000", "TRUNCATE public."+table+" as bronze_migrator")
	}

	// 7. Tenant A (sandbox) sees its own rows and not live.
	if txErr := db.WithTenantTx(ctx, pools.app, tcASandbox, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, qErr := q.GetAPIKeyByID(txCtx, keyASandbox); qErr != nil {
			t.Fatalf("Tenant A (sandbox) failed to read own key: %v", qErr)
		}
		if _, qErr := q.GetAPIKeyByID(txCtx, keyALive); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("Tenant A (sandbox) saw live key: err=%v, want ErrNoRows", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("Tenant A sandbox assertions failed: %v", txErr)
	}
}

func TestRLSIntegration_DeliveryAndReplayUniqueness(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantID := mustNewID(t)
	provisionTenant(ctx, t, pools.migrator, tenantID, "tenant-dlv-"+tenantID.String()[24:])
	sourceID, _, _ := seedTenantEnvResources(ctx, t, pools.app, tenantID, db.EnvSandbox, "dlvu")
	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvSandbox}

	rawID, canonicalID := mustNewID(t), mustNewID(t)
	if err := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := sqlcgen.New(tx).InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawID,
			CreatedAt:         time.Now().UTC(),
			TenantID:          tenantID,
			Environment:       string(tc.Environment),
			SourceID:          sourceID,
			ExternalEventID:   "evt_delivery_unique_001",
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           []byte(`{}`),
			PayloadSha256:     syntheticSHA256(`{}`),
			ContentType:       "application/json",
			RequestID:         "req-delivery-unique",
		}); err != nil {
			return err
		}
		return insertCanonicalEventForRaw(txCtx, tx, canonicalID, rawID)
	}); err != nil {
		t.Fatalf("seed canonical event: %v", err)
	}
	original := seedDeliveryRows(ctx, t, pools.app, tc, canonicalID)
	batchID, otherBatchID := mustNewID(t), mustNewID(t)

	for _, tt := range []struct {
		name          string
		parent, batch *uuid.UUID
		actor, reason string
		wantCode      string
	}{
		{name: "second original for the same event and route", wantCode: "23505"},
		{name: "first replay", parent: &original.deliveryID, batch: &batchID, actor: "ops", reason: "receiver fixed"},
		{name: "same parent twice in one batch", parent: &original.deliveryID, batch: &batchID, actor: "ops", reason: "receiver fixed", wantCode: "23505"},
		{name: "same parent in a later batch", parent: &original.deliveryID, batch: &otherBatchID, actor: "ops", reason: "receiver fixed again"},
		{name: "replay without an actor", parent: &original.deliveryID, batch: &otherBatchID, reason: "receiver fixed", wantCode: "23514"},
		{name: "replay without a parent", batch: &otherBatchID, actor: "ops", reason: "receiver fixed", wantCode: "23514"},
	} {
		seed := deliverySeed{routeID: original.routeID, deliveryID: mustNewID(t), canonicalID: canonicalID}
		err := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
			return insertDelivery(txCtx, tx, tc, seed, tt.parent, tt.batch, tt.actor, tt.reason)
		})
		if tt.wantCode != "" {
			assertPGErrorCode(t, err, tt.wantCode, tt.name)
		} else if err != nil {
			t.Fatalf("%s error = %v", tt.name, err)
		}
	}
}

func TestRLSIntegration_AppendOnlyDedupAndRiverTx(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantID := mustNewID(t)
	slug := "tenant-dedup-" + tenantID.String()[24:]
	provisionTenant(ctx, t, pools.migrator, tenantID, slug)
	sourceID, _, _ := seedTenantEnvResources(ctx, t, pools.app, tenantID, db.EnvLive, "dddd")
	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}

	riverClient, err := queue.NewInsertOnlyClient(pools.app, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	rawID := mustNewID(t)
	extID := "evt_dedup_atomic_001"
	payload := []byte(`{"id":"evt_dedup_atomic_001","amount_minor":5000,"currency":"USD"}`)

	// 1. Single atomic tx: set_config + raw_event_dedup + raw_events + riverClient.InsertTx.
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantID,
			Environment:     string(db.EnvLive),
			SourceID:        sourceID,
			ExternalEventID: extID,
			RawEventID:      rawID,
		}); dedupErr != nil {
			return fmt.Errorf("dedup insert: %w", dedupErr)
		}

		if _, rawErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawID,
			CreatedAt:         time.Now().UTC(),
			TenantID:          tenantID,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   extID,
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           payload,
			PayloadSha256:     syntheticSHA256(string(payload)),
			ContentType:       "application/json",
			RequestID:         "req-atomic-tx",
		}); rawErr != nil {
			return fmt.Errorf("raw_event insert: %w", rawErr)
		}

		if _, jobErr := riverClient.InsertTx(txCtx, tx, queue.NoopJobArgs{}, nil); jobErr != nil {
			return fmt.Errorf("river InsertTx: %w", jobErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("atomic ingest tx failed: %v", txErr)
	}

	// 2. Atomic rollback verification: returning an error rolls back dedup, raw_events and river_job together.
	var jobsBefore int
	if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM river.river_job").Scan(&jobsBefore); scanErr != nil {
		t.Fatalf("count river jobs before rollback: %v", scanErr)
	}
	rbRawID := mustNewID(t)
	rbExtID := "evt_rollback_atomic_001"
	rollbackSentinel := errors.New("intentional rollback")
	rbErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantID,
			Environment:     string(db.EnvLive),
			SourceID:        sourceID,
			ExternalEventID: rbExtID,
			RawEventID:      rbRawID,
		}); dedupErr != nil {
			return dedupErr
		}
		if _, rawErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rbRawID,
			CreatedAt:         time.Now().UTC(),
			TenantID:          tenantID,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   rbExtID,
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           payload,
			PayloadSha256:     syntheticSHA256(string(payload)),
			ContentType:       "application/json",
			RequestID:         "req-rollback",
		}); rawErr != nil {
			return rawErr
		}
		if _, jobErr := riverClient.InsertTx(txCtx, tx, queue.NoopJobArgs{}, nil); jobErr != nil {
			return jobErr
		}
		return rollbackSentinel
	})
	if !errors.Is(rbErr, rollbackSentinel) {
		t.Fatalf("rollback tx err = %v, want %v", rbErr, rollbackSentinel)
	}

	var jobsAfter int
	if scanErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM river.river_job").Scan(&jobsAfter); scanErr != nil {
		t.Fatalf("count river jobs after rollback: %v", scanErr)
	}
	if jobsAfter != jobsBefore {
		t.Fatalf("river_job count after rollback = %d, want %d", jobsAfter, jobsBefore)
	}
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, qErr := q.GetRawEventByID(txCtx, rbRawID); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("rolled-back raw_event still exists: err=%v", qErr)
		}
		if _, qErr := q.GetRawEventDedup(txCtx, sqlcgen.GetRawEventDedupParams{
			TenantID:        tenantID,
			SourceID:        sourceID,
			ExternalEventID: rbExtID,
		}); !errors.Is(qErr, pgx.ErrNoRows) {
			t.Fatalf("rolled-back raw_event_dedup still exists: err=%v", qErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify rollback state failed: %v", txErr)
	}

	// 3. Duplicate delivery hits ON CONFLICT DO NOTHING -> pgx.ErrNoRows.
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, dedupErr := sqlcgen.New(tx).InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        tenantID,
			Environment:     string(db.EnvLive),
			SourceID:        sourceID,
			ExternalEventID: extID,
			RawEventID:      mustNewID(t),
		})
		if !errors.Is(dedupErr, pgx.ErrNoRows) {
			t.Fatalf("duplicate InsertRawEventDedup err = %v, want pgx.ErrNoRows", dedupErr)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("duplicate check tx failed: %v", txErr)
	}

	// 4. Append-only enforcement: bronze_app blocked by GRANT (42501); bronze_migrator blocked by trigger (55000).
	updateErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "UPDATE public.raw_events SET request_id = 'tampered' WHERE id = $1", rawID)
		return execErr
	})
	assertPGErrorCode(t, updateErr, "42501", "UPDATE raw_events as bronze_app")

	deleteErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, "DELETE FROM public.raw_events WHERE id = $1", rawID)
		return execErr
	})
	assertPGErrorCode(t, deleteErr, "42501", "DELETE raw_events as bronze_app")

	_, ownerUpdateErr := pools.migrator.Exec(ctx, "UPDATE public.raw_events SET request_id = 'tampered' WHERE id = $1", rawID)
	assertPGErrorCode(t, ownerUpdateErr, "55000", "UPDATE raw_events as bronze_migrator (append-only trigger)")

	_, ownerDeleteErr := pools.migrator.Exec(ctx, "DELETE FROM public.raw_events WHERE id = $1", rawID)
	assertPGErrorCode(t, ownerDeleteErr, "55000", "DELETE raw_events as bronze_migrator (append-only trigger)")

	_, ownerTruncateErr := pools.migrator.Exec(ctx, "TRUNCATE public.raw_events CASCADE")
	assertPGErrorCode(t, ownerTruncateErr, "55000", "TRUNCATE raw_events as bronze_migrator (append-only trigger)")

	// 5. Partition routing, child-partition direct-access denial for bronze_app and
	// child-partition append-only enforcement for bronze_migrator.
	var monthlyPart string
	if err := pools.migrator.QueryRow(ctx, "SELECT public.ensure_raw_events_partition($1)", time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)).Scan(&monthlyPart); err != nil {
		t.Fatalf("ensure_raw_events_partition(2026-03) error = %v", err)
	}
	if monthlyPart != "raw_events_y2026m03" {
		t.Fatalf("ensure_raw_events_partition(2026-03) = %q, want raw_events_y2026m03", monthlyPart)
	}

	marchRawID := mustNewID(t)
	defaultRawID := mustNewID(t)
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, err := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                marchRawID,
			CreatedAt:         time.Date(2026, time.March, 15, 12, 0, 0, 0, time.UTC),
			TenantID:          tenantID,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   "evt_part_march_001",
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           payload,
			PayloadSha256:     syntheticSHA256(string(payload)),
			ContentType:       "application/json",
			RequestID:         "req-part-march",
		}); err != nil {
			return fmt.Errorf("insert march partitioned row: %w", err)
		}
		if _, err := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                defaultRawID,
			CreatedAt:         time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
			TenantID:          tenantID,
			Environment:       string(db.EnvLive),
			SourceID:          sourceID,
			ExternalEventID:   "evt_part_default_001",
			Provider:          "stripe",
			ProviderEventType: "charge.succeeded",
			Headers:           []byte(`{}`),
			Payload:           payload,
			PayloadSha256:     syntheticSHA256(string(payload)),
			ContentType:       "application/json",
			RequestID:         "req-part-default",
		}); err != nil {
			return fmt.Errorf("insert default partitioned row: %w", err)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("partitioned inserts failed: %v", txErr)
	}

	// Verify rows landed in the expected physical child partitions via tableoid under parent RLS.
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var marchPart, defaultPart string
		if qErr := tx.QueryRow(txCtx, "SELECT tableoid::regclass::text FROM public.raw_events WHERE id = $1", marchRawID).Scan(&marchPart); qErr != nil {
			return fmt.Errorf("inspect tableoid for marchRawID: %w", qErr)
		}
		if marchPart != "raw_events_y2026m03" && marchPart != "public.raw_events_y2026m03" {
			return fmt.Errorf("marchRawID landed in partition %q, want raw_events_y2026m03", marchPart)
		}
		if qErr := tx.QueryRow(txCtx, "SELECT tableoid::regclass::text FROM public.raw_events WHERE id = $1", defaultRawID).Scan(&defaultPart); qErr != nil {
			return fmt.Errorf("inspect tableoid for defaultRawID: %w", qErr)
		}
		if defaultPart != "raw_events_default" && defaultPart != "public.raw_events_default" {
			return fmt.Errorf("defaultRawID landed in partition %q, want raw_events_default", defaultPart)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify partition routing failed: %v", txErr)
	}

	// Direct SELECT on child partitions as bronze_migrator sees 0 rows under child FORCE ROW LEVEL SECURITY.
	var ownerChildCount int
	if err := pools.migrator.QueryRow(ctx, "SELECT count(*) FROM public.raw_events_y2026m03 WHERE id = $1", marchRawID).Scan(&ownerChildCount); err != nil {
		t.Fatalf("direct child SELECT as bronze_migrator: %v", err)
	}
	if ownerChildCount != 0 {
		t.Fatalf("direct child SELECT as bronze_migrator returned %d rows, want 0 under child FORCE RLS", ownerChildCount)
	}

	// Direct SELECT on child partitions as bronze_app must be denied (42501); access must go via RLS parent.
	var dummy int
	directChildErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM public.raw_events_y2026m03").Scan(&dummy)
	assertPGErrorCode(t, directChildErr, "42501", "direct SELECT on child partition as bronze_app")
	directDefaultErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM public.raw_events_default").Scan(&dummy)
	assertPGErrorCode(t, directDefaultErr, "42501", "direct SELECT on raw_events_default as bronze_app")

	// Append-only triggers must block UPDATE, DELETE and TRUNCATE (including CASCADE past
	// the canonical_events foreign key) directly on child and default partitions too.
	_, childUpdateErr := pools.migrator.Exec(ctx, "UPDATE public.raw_events_y2026m03 SET request_id = 'tampered' WHERE id = $1", marchRawID)
	assertPGErrorCode(t, childUpdateErr, "55000", "UPDATE child partition as bronze_migrator")
	_, childDeleteErr := pools.migrator.Exec(ctx, "DELETE FROM public.raw_events_y2026m03 WHERE id = $1", marchRawID)
	assertPGErrorCode(t, childDeleteErr, "55000", "DELETE child partition as bronze_migrator")
	_, childTruncErr := pools.migrator.Exec(ctx, "TRUNCATE public.raw_events_y2026m03 CASCADE")
	assertPGErrorCode(t, childTruncErr, "55000", "TRUNCATE child partition CASCADE as bronze_migrator")
	_, defaultTruncErr := pools.migrator.Exec(ctx, "TRUNCATE public.raw_events_default CASCADE")
	assertPGErrorCode(t, defaultTruncErr, "55000", "TRUNCATE default partition CASCADE as bronze_migrator")

	// 6. Test transactional default-partition recovery: move the 2020-01 row from raw_events_default
	// into a newly created raw_events_y2020m01 partition while preserving payload, child FORCE RLS
	// and append-only triggers on both partitions. A canonical event references the moved receipt,
	// so the split must also keep that foreign key intact.
	canonicalID := mustNewID(t)
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		return insertCanonicalEventForRaw(txCtx, tx, canonicalID, defaultRawID)
	}); txErr != nil {
		t.Fatalf("insert canonical event referencing raw_events_default: %v", txErr)
	}
	var movedCount int64
	if err := pools.migrator.QueryRow(
		ctx,
		"SELECT public.split_raw_events_default_partition($1)",
		time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
	).Scan(&movedCount); err != nil {
		t.Fatalf("split_raw_events_default_partition(2020-01) error = %v", err)
	}
	if movedCount != 1 {
		t.Fatalf("split_raw_events_default_partition(2020-01) moved = %d, want 1", movedCount)
	}

	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var splitPart string
		if qErr := tx.QueryRow(txCtx, "SELECT tableoid::regclass::text FROM public.raw_events WHERE id = $1", defaultRawID).Scan(&splitPart); qErr != nil {
			return fmt.Errorf("inspect tableoid after split: %w", qErr)
		}
		if splitPart != "raw_events_y2020m01" && splitPart != "public.raw_events_y2020m01" {
			return fmt.Errorf("defaultRawID after split in %q, want raw_events_y2020m01", splitPart)
		}
		got, getErr := sqlcgen.New(tx).GetRawEventByID(txCtx, defaultRawID)
		if getErr != nil {
			return getErr
		}
		if !bytes.Equal(got.Payload, payload) {
			return errors.New("defaultRawID payload changed after default-partition split")
		}
		var linkedRawID uuid.UUID
		if qErr := tx.QueryRow(txCtx, `
			SELECT r.id
			FROM public.canonical_events c
			INNER JOIN public.raw_events r ON r.created_at = c.raw_event_created_at AND r.id = c.raw_event_id
			WHERE c.id = $1
		`, canonicalID).Scan(&linkedRawID); qErr != nil {
			return fmt.Errorf("follow canonical event to split receipt: %w", qErr)
		}
		if linkedRawID != defaultRawID {
			return fmt.Errorf("canonical event links to %s after split, want %s", linkedRawID, defaultRawID)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify split_raw_events_default_partition result: %v", txErr)
	}

	// The re-added foreign key must be validated and must still reject a missing receipt.
	var fkValidated bool
	if err := pools.migrator.QueryRow(ctx, `
		SELECT convalidated
		FROM pg_constraint
		WHERE conrelid = 'public.canonical_events'::regclass AND conname = 'fk_canonical_events_raw_event'
	`).Scan(&fkValidated); err != nil {
		t.Fatalf("inspect fk_canonical_events_raw_event after split: %v", err)
	}
	if !fkValidated {
		t.Fatal("fk_canonical_events_raw_event is not validated after split")
	}
	orphanErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(txCtx, `
			INSERT INTO public.canonical_events (
			  id, tenant_id, environment, source_id, raw_event_id, raw_event_created_at,
			  provider, external_event_id, event_type, occurred_at, data
			) VALUES ($1, $2, $3, $4, $5, now(), 'stripe', 'evt_orphan_001', 'payment.succeeded', now(), '{}'::jsonb)
		`, mustNewID(t), tenantID, string(db.EnvLive), sourceID, mustNewID(t))
		return execErr
	})
	assertPGErrorCode(t, orphanErr, "23503", "canonical event without a receipt after split")

	// Verify append-only triggers and FORCE RLS catalog flags are still enforced on both partitions
	// and on the two tables whose RLS the split suspends while it validates the foreign key.
	for _, partTable := range []string{"raw_events_default", "raw_events_y2020m01", "raw_events", "canonical_events"} {
		var rlsEnabled, rlsForced bool
		if qErr := pools.migrator.QueryRow(ctx, `
			SELECT c.relrowsecurity, c.relforcerowsecurity
			FROM pg_class c
			INNER JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public' AND c.relname = $1
		`, partTable).Scan(&rlsEnabled, &rlsForced); qErr != nil {
			t.Fatalf("inspect RLS flags for %s after split: %v", partTable, qErr)
		}
		if !rlsEnabled || !rlsForced {
			t.Fatalf("table %s RLS flags after split = (enabled=%v, forced=%v), want (true, true)", partTable, rlsEnabled, rlsForced)
		}
	}
	_, defaultAfterSplitErr := pools.migrator.Exec(ctx, "DELETE FROM public.raw_events_default")
	assertPGErrorCode(t, defaultAfterSplitErr, "55000", "DELETE raw_events_default after split")
	_, splitChildDelErr := pools.migrator.Exec(ctx, "DELETE FROM public.raw_events_y2020m01 WHERE id = $1", defaultRawID)
	assertPGErrorCode(t, splitChildDelErr, "55000", "DELETE split child partition raw_events_y2020m01")
	directSplitErr := pools.app.QueryRow(ctx, "SELECT count(*) FROM public.raw_events_y2020m01").Scan(&dummy)
	assertPGErrorCode(t, directSplitErr, "42501", "direct SELECT on split child partition as bronze_app")
}

func TestRLSIntegration_SecurityDefinerBootstrapAndSimpleProtocol(t *testing.T) {
	pools := setupIntegrationPools(t)
	ctx := t.Context()

	tenantID := mustNewID(t)
	slug := "tenant-boot-" + tenantID.String()[24:]
	provisionTenant(ctx, t, pools.migrator, tenantID, slug)
	sourceID, _, _ := seedTenantEnvResources(ctx, t, pools.app, tenantID, db.EnvLive, "eeee")

	activeSalt := []byte("0123456789abcdef")
	activeHash := syntheticSaltedHash(activeSalt, "active-secret")
	revokedHash := syntheticSaltedHash(activeSalt, "revoked-secret")
	expiredHash := syntheticSaltedHash(activeSalt, "expired-secret")
	pastTime := time.Now().UTC().Add(-1 * time.Hour)

	pausedSourceID := mustNewID(t)
	disabledSourceID := mustNewID(t)
	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, pools.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		if _, rotErr := q.RotateSourceSecrets(txCtx, sqlcgen.RotateSourceSecretsParams{
			ID:                      sourceID,
			SigningSecretCiphertext: []byte("synthetic_v2_primary_ciphertext"),
			KeyVersion:              2,
		}); rotErr != nil {
			return fmt.Errorf("rotate source secrets: %w", rotErr)
		}

		if _, pausedErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      pausedSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Paused Source",
			Provider:                "stripe",
			Status:                  "paused",
			SigningSecretCiphertext: []byte("synthetic_paused_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); pausedErr != nil {
			return fmt.Errorf("create paused source: %w", pausedErr)
		}

		if _, disabledErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      disabledSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Disabled Source",
			Provider:                "stripe",
			Status:                  "disabled",
			SigningSecretCiphertext: []byte("synthetic_disabled_ciphertext"),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); disabledErr != nil {
			return fmt.Errorf("create disabled source: %w", disabledErr)
		}

		if _, activeErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Active Key",
			KeyPrefix:   "brz_live_ffff",
			KeySalt:     activeSalt,
			KeyHash:     activeHash,
			Scopes:      []string{"ingest", "read"},
		}); activeErr != nil {
			return activeErr
		}

		revokedKey, createErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Revoked Key",
			KeyPrefix:   "brz_live_gggg",
			KeySalt:     activeSalt,
			KeyHash:     revokedHash,
			Scopes:      []string{"read"},
		})
		if createErr != nil {
			return createErr
		}
		if _, revokeErr := q.RevokeAPIKey(txCtx, revokedKey.ID); revokeErr != nil {
			return revokeErr
		}

		_, expiredErr := q.CreateAPIKey(txCtx, sqlcgen.CreateAPIKeyParams{
			ID:          mustNewID(t),
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			Name:        "Expired Key",
			KeyPrefix:   "brz_live_hhhh",
			KeySalt:     activeSalt,
			KeyHash:     expiredHash,
			Scopes:      []string{"read"},
			ExpiresAt:   &pastTime,
		})
		return expiredErr
	}); txErr != nil {
		t.Fatalf("seed bootstrap fixtures failed: %v", txErr)
	}

	// Connect as bronze_app using PgBouncer-compatible QueryExecModeSimpleProtocol.
	simplePool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL:    pools.appURL,
		SimpleProtocol: true,
		MaxConns:       4,
		MinConns:       1,
	})
	if err != nil {
		t.Fatalf("create simple-protocol pool: %v", err)
	}
	defer simplePool.Close()

	// 1. ResolveSourceContext returns dual-secret rotated metadata with NO tenant context set.
	resolved, err := db.ResolveSourceContext(ctx, simplePool, sourceID)
	if err != nil {
		t.Fatalf("ResolveSourceContext() error = %v", err)
	}
	if resolved.TenantID != tenantID || resolved.Environment != db.EnvLive || resolved.Provider != "stripe" {
		t.Fatalf("unexpected resolved source: %s", resolved)
	}
	if resolved.KeyVersion != 2 || resolved.SecondaryKeyVersion == nil || *resolved.SecondaryKeyVersion != 1 {
		t.Fatalf("rotated key versions = (primary=%d, secondary=%v), want (2, 1)", resolved.KeyVersion, resolved.SecondaryKeyVersion)
	}
	if string(resolved.SigningSecretCiphertext) != "synthetic_v2_primary_ciphertext" ||
		string(resolved.SecondarySecretCiphertext) != "synthetic_aes256gcm_ciphertext_bytes" {
		t.Fatal("rotated primary/secondary ciphertexts did not match expected values")
	}

	// Unknown and disabled sources return ErrNoRows; paused source returns status="paused" for 503 Retry-After.
	if _, missingErr := db.ResolveSourceContext(ctx, simplePool, mustNewID(t)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("unknown source ResolveSourceContext err = %v, want ErrNoRows", missingErr)
	}
	if _, disabledErr := db.ResolveSourceContext(ctx, simplePool, disabledSourceID); !errors.Is(disabledErr, pgx.ErrNoRows) {
		t.Fatalf("disabled source ResolveSourceContext err = %v, want ErrNoRows", disabledErr)
	}
	pausedResolved, pausedErr := db.ResolveSourceContext(ctx, simplePool, pausedSourceID)
	if pausedErr != nil || pausedResolved.Status != "paused" {
		t.Fatalf("paused source ResolveSourceContext = (%s, %v), want status=paused", pausedResolved, pausedErr)
	}

	// 2. AuthenticateAPIKey by unique prefix returns salt + hash for constant-time Go verification.
	authed, err := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_ffff")
	if err != nil {
		t.Fatalf("AuthenticateAPIKey(active) error = %v", err)
	}
	if authed.TenantID != tenantID || authed.Environment != db.EnvLive || !authed.HasScope("ingest") {
		t.Fatalf("unexpected authenticated key: %s", authed)
	}
	if !authed.VerifyHash(syntheticSaltedHash(authed.KeySalt, "active-secret")) {
		t.Fatal("VerifyHash failed for valid salted API key")
	}
	if authed.VerifyHash(syntheticSaltedHash(authed.KeySalt, "wrong-secret")) {
		t.Fatal("VerifyHash succeeded for invalid API key")
	}

	if _, revErr := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_gggg"); !errors.Is(revErr, pgx.ErrNoRows) {
		t.Fatalf("revoked key AuthenticateAPIKey err = %v, want ErrNoRows", revErr)
	}
	if _, expErr := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_hhhh"); !errors.Is(expErr, pgx.ErrNoRows) {
		t.Fatalf("expired key AuthenticateAPIKey err = %v, want ErrNoRows", expErr)
	}

	// 3. Verify WithTenantTx + sqlcgen also works over SimpleProtocol.
	if txErr := db.WithTenantTx(ctx, simplePool, authed.TenantContext(), func(txCtx context.Context, tx pgx.Tx) error {
		sources, listErr := sqlcgen.New(tx).ListSources(txCtx, sqlcgen.ListSourcesParams{
			TenantID:    tenantID,
			Environment: string(db.EnvLive),
			PageLimit:   10,
		})
		if listErr != nil {
			return listErr
		}
		if len(sources) != 3 {
			t.Fatalf("ListSources over SimpleProtocol len = %d, want 3", len(sources))
		}
		return nil
	}); txErr != nil {
		t.Fatalf("WithTenantTx over SimpleProtocol failed: %v", txErr)
	}

	// 4. Suspending the tenant (via bronze_migrator) immediately blocks both bootstrap lookups.
	if _, suspErr := pools.migrator.Exec(ctx, "UPDATE public.tenants SET status = 'suspended' WHERE id = $1", tenantID); suspErr != nil {
		t.Fatalf("suspend tenant: %v", suspErr)
	}
	if _, srcErr := db.ResolveSourceContext(ctx, simplePool, sourceID); !errors.Is(srcErr, pgx.ErrNoRows) {
		t.Fatalf("suspended tenant ResolveSourceContext err = %v, want ErrNoRows", srcErr)
	}
	if _, keyErr := db.AuthenticateAPIKey(ctx, simplePool, "brz_live_ffff"); !errors.Is(keyErr, pgx.ErrNoRows) {
		t.Fatalf("suspended tenant AuthenticateAPIKey err = %v, want ErrNoRows", keyErr)
	}
}

func assertPGErrorCode(t *testing.T, err error, wantCode, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want Postgres SQLSTATE %s", label, wantCode)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("%s error = %T (%v), want *pgconn.PgError with SQLSTATE %s", label, err, err, wantCode)
	}
	if pgErr.Code != wantCode {
		t.Fatalf("%s SQLSTATE = %q (%s), want %q", label, pgErr.Code, pgErr.Message, wantCode)
	}
}
