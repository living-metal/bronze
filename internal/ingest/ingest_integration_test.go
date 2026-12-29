package ingest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/queue"
)

func setupIngestIntegrationPools(t *testing.T) (migratorPool, appPool *pgxpool.Pool) {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but DB test URLs are unset")
		}
		t.Skip("skipping postgres ingest integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()

	var err error
	migratorPool, err = db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(migratorURL), MaxConns: 4, MinConns: 1})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	t.Cleanup(migratorPool.Close)

	if roleErr := db.VerifyMigratorRole(ctx, migratorPool); roleErr != nil {
		t.Fatalf("VerifyMigratorRole() error = %v", roleErr)
	}

	appPool, err = db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 12, MinConns: 2})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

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

	return migratorPool, appPool
}

func TestIngestIntegration_EndToEndAtomicTxAndRotation(t *testing.T) {
	migratorPool, appPool := setupIngestIntegrationPools(t)
	ctx := t.Context()

	riverClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	// Build a multi-version keyring (v2 active, v1 previous) via production config loader
	// to verify real cross-version decryption when a source holds a v2 primary and v1 secondary.
	masterKeyV1 := make([]byte, crypto.KeySize)
	masterKeyV2 := make([]byte, crypto.KeySize)
	for i := range masterKeyV1 {
		masterKeyV1[i] = byte(0x20 + i)
		masterKeyV2[i] = byte(0x50 + i)
	}
	keyringV1, err := crypto.NewSingleKeyring(1, hex.EncodeToString(masterKeyV1))
	if err != nil {
		t.Fatalf("NewSingleKeyring(v1) error = %v", err)
	}
	keyringV2, err := crypto.NewKeyringFromConfig(2, hex.EncodeToString(masterKeyV2), "1:"+hex.EncodeToString(masterKeyV1))
	if err != nil {
		t.Fatalf("NewKeyringFromConfig(v2+v1) error = %v", err)
	}

	var (
		clockMu sync.Mutex
		now     = time.Now().UTC().Truncate(time.Second)
	)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceNow := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}

	svc, err := ingest.NewPostgresService(appPool, riverClient, keyringV2, ingest.SourceCacheOptions{
		TTL:             60 * time.Second,
		RefreshCooldown: 5 * time.Second,
		Now:             getNow,
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	apiSrv := api.New(api.Options{
		Ingester:           svc,
		MaxIngestBodyBytes: 512,
	})
	httpSrv := httptest.NewServer(apiSrv.Router)
	t.Cleanup(httpSrv.Close)

	tenantID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	tenantBID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	for _, item := range []struct {
		id   uuid.UUID
		slug string
	}{
		{id: tenantID, slug: "ingest-int-a-" + tenantID.String()[24:]},
		{id: tenantBID, slug: "ingest-int-b-" + tenantBID.String()[24:]},
	} {
		if _, createErr := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
			ID:     item.id,
			Name:   "Ingest Tenant " + item.slug,
			Slug:   item.slug,
			Status: "active",
		}); createErr != nil {
			t.Fatalf("CreateTenant() error = %v", createErr)
		}
	}

	sourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	pausedSourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	disabledSourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	sourceBID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}

	secretV1 := []byte("synthetic_integration_secret_v1")
	secretV2 := []byte("synthetic_integration_secret_v2")
	sealWithKeyring := func(kr *crypto.Keyring, tid, srcID uuid.UUID, plaintext []byte) ([]byte, int32) {
		aad := crypto.SourceSecretAAD(tid, string(db.EnvLive), srcID, kr.ActiveVersion())
		ct, ver, encErr := kr.Encrypt(plaintext, aad)
		if encErr != nil {
			t.Fatalf("Encrypt() error = %v", encErr)
		}
		return ct, ver
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		// Initial source secret encrypted under master key v1.
		ct1, ver1 := sealWithKeyring(keyringV1, tenantID, sourceID, secretV1)
		if _, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Live",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ct1,
			KeyVersion:              ver1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); srcErr != nil {
			return srcErr
		}

		ctP, verP := sealWithKeyring(keyringV1, tenantID, pausedSourceID, secretV1)
		if _, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      pausedSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Paused",
			Provider:                ingest.ProviderStripe,
			Status:                  "paused",
			SigningSecretCiphertext: ctP,
			KeyVersion:              verP,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}); srcErr != nil {
			return srcErr
		}

		ctD, verD := sealWithKeyring(keyringV1, tenantID, disabledSourceID, secretV1)
		_, srcErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      disabledSourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Disabled",
			Provider:                ingest.ProviderStripe,
			Status:                  "disabled",
			SigningSecretCiphertext: ctD,
			KeyVersion:              verD,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return srcErr
	}); txErr != nil {
		t.Fatalf("seed tenant A sources failed: %v", txErr)
	}

	tcB := db.TenantContext{TenantID: tenantBID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tcB, func(txCtx context.Context, tx pgx.Tx) error {
		ctB, verB := sealWithKeyring(keyringV1, tenantBID, sourceBID, secretV1)
		_, srcErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceBID,
			TenantID:                tenantBID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Tenant B",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ctB,
			KeyVersion:              verB,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return srcErr
	}); txErr != nil {
		t.Fatalf("seed tenant B source failed: %v", txErr)
	}

	postWebhook := func(targetSourceID uuid.UUID, sigHeader string, body []byte) *http.Response {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/v1/ingest/"+targetSourceID.String(), bytes.NewReader(body))
		if reqErr != nil {
			t.Fatalf("NewRequest() error = %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Stripe-Test/1.0")
		req.Header.Set("Authorization", "Bearer synthetic_must_be_scrubbed")
		if sigHeader != "" {
			req.Header.Set("Stripe-Signature", sigHeader)
		}
		resp, doErr := httpSrv.Client().Do(req)
		if doErr != nil {
			t.Fatalf("Do() error = %v", doErr)
		}
		return resp
	}

	countNormalizeJobs := func(srcID uuid.UUID) int {
		var count int
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2",
			queue.NormalizeRawEventKind,
			srcID.String(),
		).Scan(&count); scanErr != nil {
			t.Fatalf("count river jobs: %v", scanErr)
		}
		return count
	}

	// 1. Concurrent duplicate storm for Payout 17 sale evt_017: 10 simultaneous requests
	// must produce exactly 1 HTTP 202, 9 HTTP 200, 1 raw_event_dedup, 1 raw_events and 1 River job.
	body1 := []byte(`{ "id": "evt_017", "type": "charge.succeeded", "amount_minor": 2450 }`)
	sig1 := ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1)

	const concurrentDuplicates = 10
	type dupOutcome struct {
		status int
		res    ingest.Result
		err    error
	}
	outcomes := make([]dupOutcome, concurrentDuplicates)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(concurrentDuplicates)
	for i := range concurrentDuplicates {
		go func(idx int) {
			defer wg.Done()
			<-startGate
			resp := postWebhook(sourceID, sig1, body1)
			defer func() { _ = resp.Body.Close() }()
			var res ingest.Result
			decErr := json.NewDecoder(resp.Body).Decode(&res)
			outcomes[idx] = dupOutcome{status: resp.StatusCode, res: res, err: decErr}
		}(i)
	}
	close(startGate)
	wg.Wait()

	var (
		acceptedCount  int
		duplicateCount int
		rawID1         uuid.UUID
	)
	for _, o := range outcomes {
		if o.err != nil {
			t.Fatalf("decode concurrent evt_017 response: %v", o.err)
		}
		switch o.status {
		case http.StatusAccepted:
			acceptedCount++
			parsed, parseErr := uuid.Parse(o.res.RawEventID)
			if parseErr != nil || parsed.Version() != 7 {
				t.Fatalf("raw_event_id = %q, want UUIDv7", o.res.RawEventID)
			}
			rawID1 = parsed
		case http.StatusOK:
			duplicateCount++
		default:
			t.Fatalf("unexpected concurrent evt_017 status = %d", o.status)
		}
	}
	if acceptedCount != 1 || duplicateCount != concurrentDuplicates-1 {
		t.Fatalf("concurrent evt_017 outcomes = (202=%d, 200=%d), want (1, %d)", acceptedCount, duplicateCount, concurrentDuplicates-1)
	}
	if jobs := countNormalizeJobs(sourceID); jobs != 1 {
		t.Fatalf("river normalize job count = %d, want 1", jobs)
	}

	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var dedupRows, rawRows int
		if err := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_event_dedup WHERE source_id = $1 AND external_event_id = 'evt_017'", sourceID).Scan(&dedupRows); err != nil {
			return err
		}
		if err := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_events WHERE source_id = $1 AND external_event_id = 'evt_017'", sourceID).Scan(&rawRows); err != nil {
			return err
		}
		if dedupRows != 1 || rawRows != 1 {
			t.Fatalf("durable evt_017 row counts = (dedup=%d, raw_events=%d), want (1, 1)", dedupRows, rawRows)
		}

		row, getErr := sqlcgen.New(tx).GetRawEventByID(txCtx, rawID1)
		if getErr != nil {
			return getErr
		}
		if !bytes.Equal(row.Payload, body1) {
			t.Fatalf("stored payload mismatch: got %q, want %q", row.Payload, body1)
		}
		wantSum := sha256.Sum256(body1)
		if !bytes.Equal(row.PayloadSha256, wantSum[:]) {
			t.Fatal("stored payload_sha256 mismatch")
		}
		if strings.Contains(string(row.Headers), "synthetic_must_be_scrubbed") || strings.Contains(string(row.Headers), "stripe-signature") {
			t.Fatalf("stored raw_events.headers leaked sensitive header: %s", row.Headers)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify raw_events row failed: %v", txErr)
	}

	// 2. Second tenant sending identical external event ID evt_017 -> 202 Accepted independently.
	respTenantB := postWebhook(sourceBID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = respTenantB.Body.Close() }()
	if respTenantB.StatusCode != http.StatusAccepted {
		t.Fatalf("tenant B identical evt_017 status = %d, want 202", respTenantB.StatusCode)
	}
	if jobs := countNormalizeJobs(sourceBID); jobs != 1 {
		t.Fatalf("tenant B river normalize job count = %d, want 1", jobs)
	}

	// 3. Invalid signature -> 401; expired timestamp -> 401; oversized -> 413.
	respBadSig := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader([]byte("wrong_secret"), getNow(), body1), body1)
	defer func() { _ = respBadSig.Body.Close() }()
	if respBadSig.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", respBadSig.StatusCode)
	}

	respExp := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow().Add(-10*time.Minute), body1), body1)
	defer func() { _ = respExp.Body.Close() }()
	if respExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired timestamp status = %d, want 401", respExp.StatusCode)
	}

	bigBody := []byte(`{"id":"evt_big","pad":"` + strings.Repeat("x", 600) + `"}`)
	respBig := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bigBody), bigBody)
	defer func() { _ = respBig.Body.Close() }()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", respBig.StatusCode)
	}

	// 4. Zero-downtime dual-secret rotation across master-key versions (v2 primary, v1 secondary).
	// Notice respBadSig just triggered a refresh and started the 5s cooldown. Rotating immediately
	// inside that cooldown MUST return retryable 503 Retry-After (never permanent 401), and succeed
	// with 202 Accepted once the cooldown window elapses.
	ct2, ver2 := sealWithKeyring(keyringV2, tenantID, sourceID, secretV2)
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, rotErr := sqlcgen.New(tx).RotateSourceSecrets(txCtx, sqlcgen.RotateSourceSecretsParams{
			ID:                      sourceID,
			SigningSecretCiphertext: ct2,
			KeyVersion:              ver2,
		})
		return rotErr
	}); txErr != nil {
		t.Fatalf("RotateSourceSecrets() error = %v", txErr)
	}

	bodyNew := []byte(`{"id":"evt_int_rot_new","type":"charge.succeeded"}`)
	respThrottled := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV2, getNow(), bodyNew), bodyNew)
	defer func() { _ = respThrottled.Body.Close() }()
	if respThrottled.StatusCode != http.StatusServiceUnavailable || respThrottled.Header.Get("Retry-After") == "" {
		t.Fatalf("rotated webhook during refresh cooldown status=%d retry-after=%q, want retryable 503 with Retry-After", respThrottled.StatusCode, respThrottled.Header.Get("Retry-After"))
	}

	advanceNow(6 * time.Second)
	respNew := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV2, getNow(), bodyNew), bodyNew)
	defer func() { _ = respNew.Body.Close() }()
	if respNew.StatusCode != http.StatusAccepted {
		t.Fatalf("rotated new-secret (v2 master key) webhook status = %d, want 202", respNew.StatusCode)
	}

	bodyOld := []byte(`{"id":"evt_int_rot_old","type":"charge.succeeded"}`)
	respOld := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bodyOld), bodyOld)
	defer func() { _ = respOld.Body.Close() }()
	if respOld.StatusCode != http.StatusAccepted {
		t.Fatalf("rotated secondary-secret (v1 master key) webhook status = %d, want 202", respOld.StatusCode)
	}

	// 5. Immediate revocation of secondary secret WITHOUT advancing cache TTL!
	// Live DB revision check inside PersistWebhook detects secondary_key_version changed,
	// forces cache reload and rejects the removed secret immediately with 401.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, clearErr := sqlcgen.New(tx).ClearSecondarySourceSecret(txCtx, sourceID)
		return clearErr
	}); txErr != nil {
		t.Fatalf("ClearSecondarySourceSecret() error = %v", txErr)
	}
	bodyAfterClear := []byte(`{"id":"evt_int_after_clear","type":"charge.succeeded"}`)
	respAfterClear := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bodyAfterClear), bodyAfterClear)
	defer func() { _ = respAfterClear.Body.Close() }()
	if respAfterClear.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old secret immediately after ClearSecondarySourceSecret (no TTL wait) status = %d, want 401", respAfterClear.StatusCode)
	}

	// 6. Immediate enforcement of pausing/disabling a previously cached active source
	// and suspending a previously cached active tenant WITHOUT waiting for cache TTL!
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(txCtx, "UPDATE public.sources SET status = 'paused' WHERE id = $1", sourceID)
		return err
	}); txErr != nil {
		t.Fatalf("pause cached source: %v", txErr)
	}
	bodyPausedLive := []byte(`{"id":"evt_live_paused_now","type":"charge.succeeded"}`)
	respPausedLive := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV2, getNow(), bodyPausedLive), bodyPausedLive)
	defer func() { _ = respPausedLive.Body.Close() }()
	if respPausedLive.StatusCode != http.StatusServiceUnavailable || respPausedLive.Header.Get("Retry-After") == "" {
		t.Fatalf("cached source paused mid-TTL status=%d retry-after=%q, want 503 with Retry-After", respPausedLive.StatusCode, respPausedLive.Header.Get("Retry-After"))
	}

	// Re-activate and cache sourceID, then disable it immediately.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(txCtx, "UPDATE public.sources SET status = 'active' WHERE id = $1", sourceID)
		return err
	}); txErr != nil {
		t.Fatalf("re-activate source: %v", txErr)
	}
	bodyReActive := []byte(`{"id":"evt_reactivated","type":"charge.succeeded"}`)
	respReActive := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV2, getNow(), bodyReActive), bodyReActive)
	defer func() { _ = respReActive.Body.Close() }()
	if respReActive.StatusCode != http.StatusAccepted {
		t.Fatalf("re-activated source status = %d, want 202", respReActive.StatusCode)
	}

	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(txCtx, "UPDATE public.sources SET status = 'disabled' WHERE id = $1", sourceID)
		return err
	}); txErr != nil {
		t.Fatalf("disable cached source: %v", txErr)
	}
	bodyDisabledLive := []byte(`{"id":"evt_live_disabled_now","type":"charge.succeeded"}`)
	respDisabledLive := postWebhook(sourceID, ingest.ComputeStripeSignatureHeader(secretV2, getNow(), bodyDisabledLive), bodyDisabledLive)
	defer func() { _ = respDisabledLive.Body.Close() }()
	if respDisabledLive.StatusCode != http.StatusNotFound {
		t.Fatalf("cached source disabled mid-TTL status = %d, want 404", respDisabledLive.StatusCode)
	}

	// Suspend tenant B while sourceBID is still cached and verify immediate 404.
	if _, suspErr := migratorPool.Exec(ctx, "UPDATE public.tenants SET status = 'suspended' WHERE id = $1", tenantBID); suspErr != nil {
		t.Fatalf("suspend tenant B: %v", suspErr)
	}
	bodySuspTenant := []byte(`{"id":"evt_suspended_tenant_b","type":"charge.succeeded"}`)
	respSuspTenant := postWebhook(sourceBID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), bodySuspTenant), bodySuspTenant)
	defer func() { _ = respSuspTenant.Body.Close() }()
	if respSuspTenant.StatusCode != http.StatusNotFound {
		t.Fatalf("cached source under suspended tenant status = %d, want 404", respSuspTenant.StatusCode)
	}

	// 7. Static paused & disabled sources.
	respPaused := postWebhook(pausedSourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = respPaused.Body.Close() }()
	if respPaused.StatusCode != http.StatusServiceUnavailable || respPaused.Header.Get("Retry-After") == "" {
		t.Fatalf("paused source status=%d retry-after=%q, want 503 with Retry-After", respPaused.StatusCode, respPaused.Header.Get("Retry-After"))
	}

	respDisabled := postWebhook(disabledSourceID, ingest.ComputeStripeSignatureHeader(secretV1, getNow(), body1), body1)
	defer func() { _ = respDisabled.Body.Close() }()
	if respDisabled.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled source status = %d, want 404", respDisabled.StatusCode)
	}
}

type failingJobInserter struct {
	err error
}

func (f failingJobInserter) InsertTx(_ context.Context, _ pgx.Tx, _ river.JobArgs, _ *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	return nil, f.err
}

func TestIngestIntegration_AtomicRollbackOnRiverError(t *testing.T) {
	migratorPool, appPool := setupIngestIntegrationPools(t)
	ctx := t.Context()

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x70 + i)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	tenantID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	sourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	if _, createErr := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "Rollback Tenant",
		Slug:   "rollback-int-" + tenantID.String()[24:],
		Status: "active",
	}); createErr != nil {
		t.Fatalf("CreateTenant() error = %v", createErr)
	}

	secret := []byte("synthetic_rollback_stripe_secret")
	aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), sourceID, 1)
	ct, ver, err := keyring.Encrypt(secret, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, srcErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Rollback Test",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ct,
			KeyVersion:              ver,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return srcErr
	}); txErr != nil {
		t.Fatalf("CreateSource() error = %v", txErr)
	}

	// 1. Wire production PostgresStore with a failing JobInserter and verify atomic rollback.
	sentinelErr := errors.New("simulated river insert failure")
	failingSvc, err := ingest.NewPostgresService(appPool, failingJobInserter{err: sentinelErr}, keyring, ingest.SourceCacheOptions{})
	if err != nil {
		t.Fatalf("NewPostgresService(failing) error = %v", err)
	}

	body := []byte(`{"id":"evt_atomic_rollback_001","type":"charge.succeeded","amount_minor":3200}`)
	hdrs := http.Header{}
	hdrs.Set("Content-Type", "application/json")
	hdrs.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, time.Now().UTC(), body))

	if _, ingestErr := failingSvc.Ingest(ctx, sourceID, hdrs, body); !errors.Is(ingestErr, sentinelErr) {
		t.Fatalf("failingSvc.Ingest() err = %v, want %v", ingestErr, sentinelErr)
	}

	// Confirm 0 dedup rows, 0 raw_events rows and 0 river_job rows persisted.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var dedupRows, rawRows int
		if qErr := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_event_dedup WHERE source_id = $1 AND external_event_id = 'evt_atomic_rollback_001'", sourceID).Scan(&dedupRows); qErr != nil {
			return qErr
		}
		if qErr := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_events WHERE source_id = $1 AND external_event_id = 'evt_atomic_rollback_001'", sourceID).Scan(&rawRows); qErr != nil {
			return qErr
		}
		if dedupRows != 0 || rawRows != 0 {
			t.Fatalf("rows persisted after River failure = (dedup=%d, raw_events=%d), want (0, 0)", dedupRows, rawRows)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify rolled-back state: %v", txErr)
	}

	// 2. Retry the exact same webhook with the real River client and confirm 1 of each record commits.
	realRiver, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}
	realSvc, err := ingest.NewPostgresService(appPool, realRiver, keyring, ingest.SourceCacheOptions{})
	if err != nil {
		t.Fatalf("NewPostgresService(real) error = %v", err)
	}
	res, err := realSvc.Ingest(ctx, sourceID, hdrs, body)
	if err != nil {
		t.Fatalf("retry realSvc.Ingest() error = %v", err)
	}
	if res.Duplicate || res.Status != "accepted" || res.RawEventID == "" {
		t.Fatalf("retry result = %+v, want newly accepted event", res)
	}

	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var dedupRows, rawRows int
		if qErr := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_event_dedup WHERE source_id = $1 AND external_event_id = 'evt_atomic_rollback_001'", sourceID).Scan(&dedupRows); qErr != nil {
			return qErr
		}
		if qErr := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_events WHERE source_id = $1 AND external_event_id = 'evt_atomic_rollback_001'", sourceID).Scan(&rawRows); qErr != nil {
			return qErr
		}
		if dedupRows != 1 || rawRows != 1 {
			t.Fatalf("rows after retry = (dedup=%d, raw_events=%d), want (1, 1)", dedupRows, rawRows)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify retried state: %v", txErr)
	}

	var jobCount int
	if err := appPool.QueryRow(ctx, "SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2", queue.NormalizeRawEventKind, sourceID.String()).Scan(&jobCount); err != nil {
		t.Fatalf("count river jobs after retry: %v", err)
	}
	if jobCount != 1 {
		t.Fatalf("river job count after retry = %d, want 1", jobCount)
	}
}

func TestIngestIntegration_RevocationLockInterleaving(t *testing.T) {
	migratorPool, appPool := setupIngestIntegrationPools(t)
	ctx := t.Context()

	riverClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x90 + i)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	svc, err := ingest.NewPostgresService(appPool, riverClient, keyring, ingest.SourceCacheOptions{
		TTL: 60 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	tenantID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	sourceID, err := db.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	if _, createErr := sqlcgen.New(migratorPool).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID:     tenantID,
		Name:   "Interleaving Tenant",
		Slug:   "interleave-" + tenantID.String()[24:],
		Status: "active",
	}); createErr != nil {
		t.Fatalf("CreateTenant() error = %v", createErr)
	}

	secret := []byte("synthetic_interleave_stripe_secret")
	aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), sourceID, 1)
	ct, ver, err := keyring.Encrypt(secret, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, srcErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe Interleave",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ct,
			KeyVersion:              ver,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return srcErr
	}); txErr != nil {
		t.Fatalf("CreateSource() error = %v", txErr)
	}

	sendEvent := func(evtID string) error {
		body := []byte(`{"id":"` + evtID + `","type":"charge.succeeded"}`)
		hdrs := http.Header{}
		hdrs.Set("Content-Type", "application/json")
		hdrs.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, time.Now().UTC(), body))
		_, ingestErr := svc.Ingest(ctx, sourceID, hdrs, body)
		return ingestErr
	}

	// Prime the cache with one accepted event.
	if primeErr := sendEvent("evt_interleave_prime"); primeErr != nil {
		t.Fatalf("prime Ingest() error = %v", primeErr)
	}

	// 1. Hold an uncommitted operator pause on public.sources; concurrent Ingest MUST block
	// on FOR SHARE OF s until the operator commits, then observe paused status and reject.
	txOp, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin operator pause tx: %v", err)
	}
	defer func() {
		if rbErr := txOp.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			t.Errorf("rollback operator pause tx: %v", rbErr)
		}
	}()
	if _, setErr := txOp.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true), set_config('app.environment', $2, true)", tenantID.String(), string(db.EnvLive)); setErr != nil {
		t.Fatalf("set operator tenant ctx: %v", setErr)
	}
	tag, err := txOp.Exec(ctx, "UPDATE public.sources SET status = 'paused' WHERE id = $1", sourceID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("operator pause update = (%d rows, %v), want 1", tag.RowsAffected(), err)
	}

	pauseResCh := make(chan error, 1)
	go func() {
		pauseResCh <- sendEvent("evt_interleave_paused")
	}()

	select {
	case earlyErr := <-pauseResCh:
		t.Fatalf("Ingest completed before uncommitted source pause resolved (err=%v); missing FOR SHARE lock", earlyErr)
	case <-time.After(150 * time.Millisecond):
	}

	if commitErr := txOp.Commit(ctx); commitErr != nil {
		t.Fatalf("commit operator pause tx: %v", commitErr)
	}
	if gotErr := <-pauseResCh; !errors.Is(gotErr, ingest.ErrSourcePaused) {
		t.Fatalf("interleaved Ingest after source pause commit err = %v, want ErrSourcePaused", gotErr)
	}

	// Re-activate and re-cache sourceID, then interleave a concurrent tenant suspension.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, reactErr := tx.Exec(txCtx, "UPDATE public.sources SET status = 'active' WHERE id = $1", sourceID)
		return reactErr
	}); txErr != nil {
		t.Fatalf("re-activate source: %v", txErr)
	}
	if reprimeErr := sendEvent("evt_interleave_reprime"); reprimeErr != nil {
		t.Fatalf("re-prime Ingest() error = %v", reprimeErr)
	}

	// 2. Hold an uncommitted tenant suspension via bronze_migrator; concurrent Ingest MUST block
	// on FOR SHARE OF t via public.lock_tenant_for_ingest() until committed, then reject with ErrSourceNotFound.
	txSusp, err := migratorPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tenant suspend tx: %v", err)
	}
	defer func() {
		if rbErr := txSusp.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			t.Errorf("rollback tenant suspend tx: %v", rbErr)
		}
	}()
	suspTag, err := txSusp.Exec(ctx, "UPDATE public.tenants SET status = 'suspended' WHERE id = $1", tenantID)
	if err != nil || suspTag.RowsAffected() != 1 {
		t.Fatalf("suspend tenant update = (%d rows, %v), want 1", suspTag.RowsAffected(), err)
	}

	suspResCh := make(chan error, 1)
	go func() {
		suspResCh <- sendEvent("evt_interleave_suspended")
	}()

	select {
	case earlyErr := <-suspResCh:
		t.Fatalf("Ingest completed before uncommitted tenant suspension resolved (err=%v); missing FOR SHARE tenant lock", earlyErr)
	case <-time.After(150 * time.Millisecond):
	}

	if commitErr := txSusp.Commit(ctx); commitErr != nil {
		t.Fatalf("commit tenant suspend tx: %v", commitErr)
	}
	if gotErr := <-suspResCh; !errors.Is(gotErr, ingest.ErrSourceNotFound) {
		t.Fatalf("interleaved Ingest after tenant suspension commit err = %v, want ErrSourceNotFound", gotErr)
	}

	// Confirm neither blocked event was persisted.
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var count int
		if qErr := tx.QueryRow(txCtx, "SELECT count(*) FROM public.raw_events WHERE source_id = $1 AND external_event_id IN ('evt_interleave_paused', 'evt_interleave_suspended')", sourceID).Scan(&count); qErr != nil {
			return qErr
		}
		if count != 0 {
			t.Fatalf("blocked interleaved events persisted count = %d, want 0", count)
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify blocked interleaved events: %v", txErr)
	}
}
