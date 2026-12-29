package queue_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type instrumentedNormalizeWorker struct {
	river.WorkerDefaults[queue.NormalizeRawEventArgs]
	base           queue.NormalizeRawEventWorker
	sourceID       uuid.UUID
	delay          time.Duration
	started        *atomic.Int32
	canceled       *atomic.Int32
	completedCount *atomic.Int32
	onStart        func()
	completedM     *sync.Mutex
	completed      map[uuid.UUID]string
}

func (w instrumentedNormalizeWorker) NextRetry(_ *river.Job[queue.NormalizeRawEventArgs]) time.Time {
	return time.Now().Add(50 * time.Millisecond)
}

func (w instrumentedNormalizeWorker) Work(ctx context.Context, job *river.Job[queue.NormalizeRawEventArgs]) error {
	isTarget := w.sourceID == uuid.Nil || job.Args.SourceID == w.sourceID
	if isTarget {
		if w.started != nil {
			w.started.Add(1)
		}
		if w.onStart != nil {
			w.onStart()
		}

		if w.delay > 0 {
			timer := time.NewTimer(w.delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				if w.canceled != nil {
					w.canceled.Add(1)
				}
				return ctx.Err()
			case <-timer.C:
			}
		}
	}

	if err := w.base.Work(ctx, job); err != nil {
		return err
	}

	if isTarget {
		if w.completedCount != nil {
			w.completedCount.Add(1)
		}
		if w.completedM != nil {
			w.completedM.Lock()
			w.completed[job.Args.RawEventID] = job.Args.RequestID
			w.completedM.Unlock()
		}
	}
	return nil
}

func setupZeroDropPools(t *testing.T) (migratorPool, appPool *pgxpool.Pool) {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but DB test URLs are unset")
		}
		t.Skip("skipping zero-drop worker integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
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

func TestZeroDropIntegration_KillWorkerMidBurstAndRestart(t *testing.T) {
	migratorPool, appPool := setupZeroDropPools(t)
	ctx := t.Context()

	insertClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x40 + i)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	ingestSvc, err := ingest.NewPostgresService(appPool, insertClient, keyring, ingest.SourceCacheOptions{
		TTL:             60 * time.Second,
		RefreshCooldown: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	var apiLogBuf syncBuffer
	apiLogger, err := logging.New(&apiLogBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New(api) error = %v", err)
	}

	apiSrv := api.New(api.Options{
		Logger:             apiLogger,
		Ingester:           ingestSvc,
		MaxIngestBodyBytes: 1 << 20,
	})
	httpSrv := httptest.NewServer(apiSrv.Router)
	t.Cleanup(httpSrv.Close)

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
		Name:   "ZeroDrop Tenant",
		Slug:   "zerodrop-" + tenantID.String()[24:],
		Status: "active",
	}); createErr != nil {
		t.Fatalf("CreateTenant() error = %v", createErr)
	}

	webhookSecret := []byte("synthetic_zerodrop_stripe_secret")
	aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), sourceID, 1)
	ct, ver, err := keyring.Encrypt(webhookSecret, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.EnvLive}
	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		_, srcErr := sqlcgen.New(tx).CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tenantID,
			Environment:             string(db.EnvLive),
			Name:                    "Stripe ZeroDrop",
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

	var (
		workerLogBuf syncBuffer
		completedMu  sync.Mutex
		completedMap = make(map[uuid.UUID]string)
		w1Started    atomic.Int32
		w1Canceled   atomic.Int32
		w2Completed  atomic.Int32
		killTrigger  = make(chan struct{})
		killOnce     sync.Once
	)
	workerLogger, err := logging.New(&workerLogBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New(worker) error = %v", err)
	}

	noopTestHandler := func(_ context.Context, _ queue.NormalizeRawEventArgs) error { return nil }

	workers1 := river.NewWorkers()
	river.AddWorker(workers1, queue.NoopWorker{})
	river.AddWorker(workers1, instrumentedNormalizeWorker{
		base:     queue.NormalizeRawEventWorker{Logger: workerLogger, Handler: noopTestHandler},
		sourceID: sourceID,
		delay:    2 * time.Second,
		started:  &w1Started,
		canceled: &w1Canceled,
		onStart: func() {
			if w1Started.Load() >= 4 {
				killOnce.Do(func() { close(killTrigger) })
			}
		},
		completedM: &completedMu,
		completed:  completedMap,
	})

	workerClient1, err := queue.NewWorkerClient(appPool, workers1, queue.Config{
		Schema:            db.DefaultRiverSchema,
		Logger:            workerLogger,
		PollOnly:          true,
		FetchPollInterval: 100 * time.Millisecond,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 4},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(1) error = %v", err)
	}
	if startErr := workerClient1.Start(ctx); startErr != nil {
		t.Fatalf("workerClient1.Start() error = %v", startErr)
	}

	killDone := make(chan error, 1)
	go func() {
		select {
		case <-killTrigger:
			killCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			killDone <- workerClient1.StopAndCancel(killCtx)
		case <-ctx.Done():
			killCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			killDone <- workerClient1.StopAndCancel(killCtx)
		}
	}()

	var (
		waitKillOnce sync.Once
		killErr      error
	)
	waitKill := func() error {
		waitKillOnce.Do(func() {
			killErr = <-killDone
		})
		return killErr
	}
	t.Cleanup(func() {
		killOnce.Do(func() { close(killTrigger) })
		if cleanupErr := waitKill(); cleanupErr != nil {
			t.Logf("cleanup workerClient1 stop: %v", cleanupErr)
		}
	})

	const burstSize = 40
	type acceptedEvent struct {
		rawEventID uuid.UUID
		requestID  string
	}
	accepted := make([]acceptedEvent, burstSize)
	errCh := make(chan error, burstSize)

	var wg sync.WaitGroup
	wg.Add(burstSize)
	for i := range burstSize {
		go func(idx int) {
			defer wg.Done()
			reqID := uuid.Must(uuid.NewV7()).String()
			body := fmt.Appendf(nil, `{"id":"evt_zd_%02d","type":"payment_intent.succeeded","amount_minor":%d}`, idx, 1000+idx)
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/v1/ingest/"+sourceID.String(), bytes.NewReader(body))
			if reqErr != nil {
				errCh <- reqErr
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(api.RequestIDHeader, reqID)
			req.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(webhookSecret, time.Now().UTC(), body))

			resp, doErr := httpSrv.Client().Do(req)
			if doErr != nil {
				errCh <- doErr
				return
			}
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusAccepted {
				errCh <- fmt.Errorf("webhook %d status = %d, want 202", idx, resp.StatusCode)
				return
			}
			if gotEcho := resp.Header.Get(api.RequestIDHeader); gotEcho != reqID {
				errCh <- fmt.Errorf("webhook %d echoed X-Request-Id = %q, want %q", idx, gotEcho, reqID)
				return
			}
			var res ingest.Result
			if decErr := json.NewDecoder(resp.Body).Decode(&res); decErr != nil {
				errCh <- decErr
				return
			}
			rawID, parseErr := uuid.Parse(res.RawEventID)
			if parseErr != nil {
				errCh <- parseErr
				return
			}
			accepted[idx] = acceptedEvent{rawEventID: rawID, requestID: reqID}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for sendErr := range errCh {
		t.Fatalf("burst send failed: %v", sendErr)
	}

	if stopErr := waitKill(); stopErr != nil {
		t.Fatalf("workerClient1.StopAndCancel() error = %v", stopErr)
	}
	if w1Canceled.Load() == 0 {
		t.Fatal("expected at least 1 in-flight job on Worker #1 to be interrupted by StopAndCancel")
	}

	if txErr := db.WithTenantTx(ctx, appPool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		for _, item := range accepted {
			row, getErr := q.GetRawEventByID(txCtx, item.rawEventID)
			if getErr != nil {
				return fmt.Errorf("raw_events missing %s: %w", item.rawEventID, getErr)
			}
			if row.RequestID != item.requestID {
				return fmt.Errorf("raw_events.request_id = %q, want %q", row.RequestID, item.requestID)
			}
		}
		return nil
	}); txErr != nil {
		t.Fatalf("verify raw_events durability failed: %v", txErr)
	}

	var queuedJobs, incompleteBeforeRestart int
	if scanErr := appPool.QueryRow(
		ctx,
		"SELECT count(*), count(*) FILTER (WHERE state != 'completed') FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2",
		queue.NormalizeRawEventKind,
		sourceID.String(),
	).Scan(&queuedJobs, &incompleteBeforeRestart); scanErr != nil {
		t.Fatalf("count queued river jobs: %v", scanErr)
	}
	if queuedJobs != burstSize {
		t.Fatalf("river.river_job count = %d, want %d", queuedJobs, burstSize)
	}
	if incompleteBeforeRestart == 0 {
		t.Fatal("expected incomplete jobs remaining in river.river_job after Worker #1 kill")
	}

	workers2 := river.NewWorkers()
	river.AddWorker(workers2, queue.NoopWorker{})
	river.AddWorker(workers2, instrumentedNormalizeWorker{
		base:           queue.NormalizeRawEventWorker{Logger: workerLogger, Handler: noopTestHandler},
		sourceID:       sourceID,
		delay:          0,
		completedCount: &w2Completed,
		completedM:     &completedMu,
		completed:      completedMap,
	})

	workerClient2, err := queue.NewWorkerClient(appPool, workers2, queue.Config{
		Schema:            db.DefaultRiverSchema,
		Logger:            workerLogger,
		PollOnly:          true,
		FetchPollInterval: 100 * time.Millisecond,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 8},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(2) error = %v", err)
	}
	if startErr := workerClient2.Start(ctx); startErr != nil {
		t.Fatalf("workerClient2.Start() error = %v", startErr)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if stopErr := workerClient2.Stop(stopCtx); stopErr != nil {
			t.Errorf("workerClient2.Stop() error = %v", stopErr)
		}
	})

	deadline := time.Now().Add(15 * time.Second)
	for {
		var completedCount int
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2 AND state = 'completed'",
			queue.NormalizeRawEventKind,
			sourceID.String(),
		).Scan(&completedCount); scanErr != nil {
			t.Fatalf("poll completed count: %v", scanErr)
		}
		if completedCount == burstSize {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out draining burst: completed=%d/%d", completedCount, burstSize)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if int(w2Completed.Load()) < incompleteBeforeRestart {
		t.Fatalf("Worker #2 completed %d jobs, want >= %d surviving jobs", w2Completed.Load(), incompleteBeforeRestart)
	}

	apiLogs := apiLogBuf.String()
	if bytes.Contains([]byte(apiLogs), []byte("evt_zd_")) ||
		bytes.Contains([]byte(apiLogs), []byte("Stripe-Signature")) ||
		bytes.Contains([]byte(apiLogs), []byte("v1=")) {
		t.Fatalf("API logs leaked webhook payload or signature header: %s", apiLogs)
	}

	workerLogs := workerLogBuf.String()
	completedMu.Lock()
	defer completedMu.Unlock()
	if len(completedMap) != burstSize {
		t.Fatalf("processed unique raw_event_ids = %d, want %d", len(completedMap), burstSize)
	}
	for _, item := range accepted {
		if gotReqID, ok := completedMap[item.rawEventID]; !ok || gotReqID != item.requestID {
			t.Fatalf("raw_event %s completed map = (%q, %v), want %q", item.rawEventID, gotReqID, ok, item.requestID)
		}

		var dbJobReqID string
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT args->>'request_id' FROM river.river_job WHERE kind = $1 AND args->>'raw_event_id' = $2",
			queue.NormalizeRawEventKind,
			item.rawEventID.String(),
		).Scan(&dbJobReqID); scanErr != nil {
			t.Fatalf("query river job request_id for %s: %v", item.rawEventID, scanErr)
		}
		if dbJobReqID != item.requestID {
			t.Fatalf("river_job.args.request_id = %q, want %q", dbJobReqID, item.requestID)
		}

		expectedReqIDField := []byte(`"request_id":"` + item.requestID + `"`)
		if !bytes.Contains([]byte(apiLogs), expectedReqIDField) {
			t.Fatalf("API JSON logs missing request_id %q", item.requestID)
		}
		if !bytes.Contains([]byte(workerLogs), expectedReqIDField) {
			t.Fatalf("worker JSON logs missing request_id %q", item.requestID)
		}
	}
}

func TestZeroDropIntegration_DirectListenNotifyAndProductionWorkerSafety(t *testing.T) {
	_, appPool := setupZeroDropPools(t)
	ctx := t.Context()

	var logBuf syncBuffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	// 1. Verify production default worker (NewDefaultWorkersWithLogger + FetchOnlyKnownKinds)
	// does NOT silently consume or complete ingest.normalize_raw_event jobs inserted by API nodes!
	insertClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	prodWorkers := queue.NewDefaultWorkersWithLogger(logger)
	prodClient, err := queue.NewWorkerClient(appPool, prodWorkers, queue.Config{
		Schema:                 db.DefaultRiverSchema,
		Logger:                 logger,
		PollOnly:               false,
		LeaderElectionDisabled: true,
		FetchPollInterval:      50 * time.Millisecond,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 2},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(prod) error = %v", err)
	}
	if startErr := prodClient.Start(ctx); startErr != nil {
		t.Fatalf("prodClient.Start() error = %v", startErr)
	}
	var (
		prodStopOnce sync.Once
		prodStopErr  error
	)
	stopProdClient := func() error {
		prodStopOnce.Do(func() {
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			prodStopErr = prodClient.Stop(stopCtx)
		})
		return prodStopErr
	}
	t.Cleanup(func() {
		if cleanupErr := stopProdClient(); cleanupErr != nil {
			t.Logf("cleanup prodClient.Stop(): %v", cleanupErr)
		}
	})

	rawID, err := db.NewID()
	if err != nil {
		t.Fatalf("db.NewID() error = %v", err)
	}
	reqID := uuid.Must(uuid.NewV7()).String()

	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("appPool.Begin() error = %v", err)
	}
	defer func() {
		if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			t.Errorf("tx.Rollback() error = %v", rbErr)
		}
	}()

	if _, insErr := insertClient.InsertTx(ctx, tx, queue.NormalizeRawEventArgs{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       string(db.EnvSandbox),
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        rawID,
		RawEventCreatedAt: time.Now().UTC(),
		Provider:          ingest.ProviderStripe,
		RequestID:         reqID,
	}, nil); insErr != nil {
		t.Fatalf("insertClient.InsertTx() error = %v", insErr)
	}
	if commitErr := tx.Commit(ctx); commitErr != nil {
		t.Fatalf("tx.Commit() error = %v", commitErr)
	}

	time.Sleep(350 * time.Millisecond)
	var stateUnderProd string
	if scanErr := appPool.QueryRow(
		ctx,
		"SELECT state::text FROM river.river_job WHERE kind = $1 AND args->>'raw_event_id' = $2",
		queue.NormalizeRawEventKind,
		rawID.String(),
	).Scan(&stateUnderProd); scanErr != nil {
		t.Fatalf("query job state under default worker: %v", scanErr)
	}
	if stateUnderProd != "available" {
		t.Fatalf("default production worker changed normalize job state to %q, want 'available' (unconsumed)", stateUnderProd)
	}

	if stopErr := stopProdClient(); stopErr != nil {
		t.Fatalf("prodClient.Stop() error = %v", stopErr)
	}

	// 2. Now start a worker with an explicit normalization handler over direct LISTEN/NOTIFY
	// and verify the surviving job drains cleanly.
	var handled atomic.Bool
	workers := queue.NewWorkers(logger, func(_ context.Context, args queue.NormalizeRawEventArgs) error {
		if args.RawEventID == rawID {
			handled.Store(true)
		}
		return nil
	})

	client, err := queue.NewWorkerClient(appPool, workers, queue.Config{
		Schema:   db.DefaultRiverSchema,
		Logger:   logger,
		PollOnly: false,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 2},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(listen) error = %v", err)
	}
	if startErr := client.Start(ctx); startErr != nil {
		t.Fatalf("client.Start(listen) error = %v", startErr)
	}

	var (
		stopOnce sync.Once
		stopErr  error
	)
	stopClient := func() error {
		stopOnce.Do(func() {
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			stopErr = client.Stop(stopCtx)
		})
		return stopErr
	}
	t.Cleanup(func() {
		if cleanupErr := stopClient(); cleanupErr != nil {
			t.Logf("cleanup client.Stop(listen): %v", cleanupErr)
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		var state string
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT state::text FROM river.river_job WHERE kind = $1 AND args->>'raw_event_id' = $2",
			queue.NormalizeRawEventKind,
			rawID.String(),
		).Scan(&state); scanErr == nil && state == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for LISTEN/NOTIFY worker to complete job")
		}
		time.Sleep(50 * time.Millisecond)
	}

	if err := stopClient(); err != nil {
		t.Fatalf("client.Stop(listen) error = %v", err)
	}
	if !handled.Load() {
		t.Fatal("explicit normalize handler did not run for rawID")
	}
	if !bytes.Contains([]byte(logBuf.String()), []byte(`"request_id":"`+reqID+`"`)) {
		t.Fatalf("LISTEN/NOTIFY worker log missing request_id: %s", logBuf.String())
	}
}

// TestZeroDropHelperWorkerProcess is re-executed as an isolated OS subprocess by
// TestZeroDropIntegration_SubprocessCrashRecovery and deliberately killed with SIGKILL
// while holding running River jobs.
func TestZeroDropHelperWorkerProcess(t *testing.T) {
	if os.Getenv("BRONZE_ZERODROP_HELPER") != "1" {
		return
	}

	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	targetSourceID, err := uuid.Parse(os.Getenv("BRONZE_HELPER_SOURCE_ID"))
	if err != nil {
		t.Fatalf("parse BRONZE_HELPER_SOURCE_ID: %v", err)
	}

	ctx := t.Context()
	appPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 6, MinConns: 1})
	if err != nil {
		t.Fatalf("helper connect app pool: %v", err)
	}
	defer appPool.Close()

	if roleErr := db.VerifyAppRole(ctx, appPool); roleErr != nil {
		t.Fatalf("helper VerifyAppRole: %v", roleErr)
	}
	if dbErr := db.VerifyDisposableTestDBSingle(ctx, appPool); dbErr != nil {
		t.Fatalf("helper VerifyDisposableTestDBSingle: %v", dbErr)
	}

	workers := queue.NewWorkers(nil, func(jobCtx context.Context, args queue.NormalizeRawEventArgs) error {
		if args.SourceID != targetSourceID {
			return nil
		}
		// Hold jobs in running state long enough for the parent test to send SIGKILL.
		select {
		case <-time.After(30 * time.Second):
			return nil
		case <-jobCtx.Done():
			return jobCtx.Err()
		}
	})

	client, err := queue.NewWorkerClient(appPool, workers, queue.Config{
		Schema:                 db.DefaultRiverSchema,
		PollOnly:               true,
		LeaderElectionDisabled: true,
		FetchPollInterval:      50 * time.Millisecond,
		JobTimeout:             1 * time.Second,
		RescueStuckJobsAfter:   2 * time.Second,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 4},
		},
	})
	if err != nil {
		t.Fatalf("helper NewWorkerClient: %v", err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatalf("helper client.Start: %v", err)
	}

	// Block until SIGKILL from parent test.
	select {
	case <-time.After(60 * time.Second):
	case <-ctx.Done():
	}
}

type fastRetryNormalizeWorker struct {
	river.WorkerDefaults[queue.NormalizeRawEventArgs]
	base queue.NormalizeRawEventWorker
}

func (w fastRetryNormalizeWorker) NextRetry(_ *river.Job[queue.NormalizeRawEventArgs]) time.Time {
	return time.Now().Add(100 * time.Millisecond)
}

func (w fastRetryNormalizeWorker) Work(ctx context.Context, job *river.Job[queue.NormalizeRawEventArgs]) error {
	return w.base.Work(ctx, job)
}

func TestZeroDropIntegration_SubprocessCrashRecovery(t *testing.T) {
	migratorPool, appPool := setupZeroDropPools(t)
	ctx := t.Context()

	insertClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x88 + i)
	}
	keyring, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	ingestSvc, err := ingest.NewPostgresService(appPool, insertClient, keyring, ingest.SourceCacheOptions{})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}

	apiSrv := api.New(api.Options{Ingester: ingestSvc})
	httpSrv := httptest.NewServer(apiSrv.Router)
	t.Cleanup(httpSrv.Close)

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
		Name:   "Crash Recovery Tenant",
		Slug:   "crash-rec-" + tenantID.String()[24:],
		Status: "active",
	}); createErr != nil {
		t.Fatalf("CreateTenant() error = %v", createErr)
	}

	secret := []byte("synthetic_sigkill_stripe_secret")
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
			Name:                    "Stripe SIGKILL Recovery",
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

	// 1. Spawn a real OS worker subprocess that claims jobs and holds them running.
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error = %v", err)
	}
	cmd := exec.CommandContext(ctx, exePath, "-test.run=^TestZeroDropHelperWorkerProcess$")
	cmd.Env = append(os.Environ(),
		"BRONZE_ZERODROP_HELPER=1",
		"BRONZE_HELPER_SOURCE_ID="+sourceID.String(),
	)
	if startErr := cmd.Start(); startErr != nil {
		t.Fatalf("start crash-test worker subprocess: %v", startErr)
	}
	var waited atomic.Bool
	t.Cleanup(func() {
		if waited.Load() {
			return
		}
		if cmd.Process != nil {
			if killErr := cmd.Process.Kill(); killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
				t.Logf("cleanup subprocess kill: %v", killErr)
			}
		}
		if waitErr := cmd.Wait(); waitErr != nil {
			t.Logf("cleanup subprocess wait: %v", waitErr)
		}
	})

	// 2. Accept 8 webhooks via HTTP while the subprocess worker is active.
	const totalEvents = 8
	acceptedIDs := make(map[uuid.UUID]struct{}, totalEvents)
	for i := range totalEvents {
		body := fmt.Appendf(nil, `{"id":"evt_sigkill_%02d","type":"charge.succeeded","amount_minor":%d}`, i, 2000+i)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/v1/ingest/"+sourceID.String(), bytes.NewReader(body))
		if reqErr != nil {
			t.Fatalf("NewRequest() error = %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, time.Now().UTC(), body))

		resp, doErr := httpSrv.Client().Do(req)
		if doErr != nil {
			t.Fatalf("Do() error = %v", doErr)
		}
		var res ingest.Result
		decErr := json.NewDecoder(resp.Body).Decode(&res)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted || decErr != nil {
			t.Fatalf("event %d status=%d err=%v, want 202", i, resp.StatusCode, decErr)
		}
		acceptedIDs[uuid.MustParse(res.RawEventID)] = struct{}{}
	}

	// 3. Wait until the subprocess worker holds >= 2 jobs actively in 'running' state,
	// then terminate it with SIGKILL (ungraceful OS crash).
	claimDeadline := time.Now().Add(15 * time.Second)
	for {
		var running int
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2 AND state = 'running'",
			queue.NormalizeRawEventKind,
			sourceID.String(),
		).Scan(&running); scanErr != nil {
			t.Fatalf("poll running jobs: %v", scanErr)
		}
		if running >= 2 {
			break
		}
		if time.Now().After(claimDeadline) {
			t.Fatalf("timed out waiting for subprocess worker to claim jobs (running=%d)", running)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if killErr := cmd.Process.Kill(); killErr != nil {
		t.Fatalf("SIGKILL subprocess worker: %v", killErr)
	}
	waited.Store(true)
	if waitErr := cmd.Wait(); waitErr == nil {
		t.Fatal("expected non-nil exit error after SIGKILL of worker subprocess")
	}

	// Confirm jobs remain orphaned in 'running' state immediately after SIGKILL.
	var strandedRunning int
	if scanErr := appPool.QueryRow(
		ctx,
		"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2 AND state = 'running'",
		queue.NormalizeRawEventKind,
		sourceID.String(),
	).Scan(&strandedRunning); scanErr != nil {
		t.Fatalf("count stranded running jobs: %v", scanErr)
	}
	if strandedRunning < 2 {
		t.Fatalf("stranded running jobs after SIGKILL = %d, want >= 2", strandedRunning)
	}

	// 4. Wait past the shortened 2s stuck threshold, then start Recovery Worker #2 with a
	// durable disk ledger of processed raw_event_ids so River's leader rescuer recovers
	// every orphaned running job on its initial rescue tick.
	time.Sleep(2200 * time.Millisecond)

	durableLogPath := filepath.Join(t.TempDir(), "processed_raw_events.log")
	var fileMu sync.Mutex
	recordDurableCompletion := func(_ context.Context, args queue.NormalizeRawEventArgs) error {
		if args.SourceID != sourceID {
			return nil
		}
		fileMu.Lock()
		defer fileMu.Unlock()
		f, openErr := os.OpenFile(durableLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if openErr != nil {
			return openErr
		}
		defer func() { _ = f.Close() }()
		if _, writeErr := fmt.Fprintln(f, args.RawEventID.String()); writeErr != nil {
			return writeErr
		}
		return f.Sync()
	}

	recoveryWorkers := river.NewWorkers()
	river.AddWorker(recoveryWorkers, queue.NoopWorker{})
	river.AddWorker(recoveryWorkers, fastRetryNormalizeWorker{
		base: queue.NormalizeRawEventWorker{Handler: recordDurableCompletion},
	})

	recoveryClient, err := queue.NewWorkerClient(appPool, recoveryWorkers, queue.Config{
		Schema:               db.DefaultRiverSchema,
		PollOnly:             true,
		FetchPollInterval:    50 * time.Millisecond,
		JobTimeout:           1 * time.Second,
		RescueStuckJobsAfter: 2 * time.Second,
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 8},
		},
	})
	if err != nil {
		t.Fatalf("NewWorkerClient(recovery) error = %v", err)
	}
	if startErr := recoveryClient.Start(ctx); startErr != nil {
		t.Fatalf("recoveryClient.Start() error = %v", startErr)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if stopErr := recoveryClient.Stop(stopCtx); stopErr != nil {
			t.Errorf("recoveryClient.Stop() error = %v", stopErr)
		}
	})

	// 5. Wait for River to rescue the SIGKILL-orphaned running jobs and complete all 8 events.
	rescueDeadline := time.Now().Add(45 * time.Second)
	for {
		var completed int
		if scanErr := appPool.QueryRow(
			ctx,
			"SELECT count(*) FROM river.river_job WHERE kind = $1 AND args->>'source_id' = $2 AND state = 'completed'",
			queue.NormalizeRawEventKind,
			sourceID.String(),
		).Scan(&completed); scanErr != nil {
			t.Fatalf("poll recovered jobs: %v", scanErr)
		}
		if completed == totalEvents {
			break
		}
		if time.Now().After(rescueDeadline) {
			t.Fatalf("timed out waiting for River rescuer to recover SIGKILL-stranded jobs: completed=%d/%d", completed, totalEvents)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 6. Reconcile every accepted raw_event_id against the durable disk completion log.
	f, err := os.Open(durableLogPath)
	if err != nil {
		t.Fatalf("open durable completion log: %v", err)
	}
	defer func() { _ = f.Close() }()

	reconciled := make(map[uuid.UUID]struct{}, totalEvents)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		id, parseErr := uuid.Parse(line)
		if parseErr != nil {
			t.Fatalf("parse durable completion id %q: %v", line, parseErr)
		}
		reconciled[id] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan durable completion log: %v", err)
	}

	if len(reconciled) != len(acceptedIDs) {
		t.Fatalf("reconciled durable completions = %d, want %d", len(reconciled), len(acceptedIDs))
	}
	for id := range acceptedIDs {
		if _, ok := reconciled[id]; !ok {
			t.Fatalf("accepted raw_event_id %s missing from durable completion log after SIGKILL recovery", id)
		}
	}
}
