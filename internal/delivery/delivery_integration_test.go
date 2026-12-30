package delivery_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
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
	"github.com/living-metal/bronze/internal/adapter/stripe"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/netguard"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/routing"
)

const (
	billingURL   = "https://billing.example.com/hooks"
	analyticsURL = "https://analytics.example.com/hooks"
	sourceSecret = "synthetic_stripe_secret_delivery_test"
	// afterCrash is longer than a default route timeout plus the live-attempt grace.
	afterCrash = 31 * time.Second
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type receivedRequest struct {
	url    string
	header http.Header
	body   []byte
}

// receiver is an injected transport. Each URL answers its scripted statuses in order and then
// repeats the last one. An unscripted URL answers 204.
type receiver struct {
	mu       sync.Mutex
	statuses map[string][]int
	requests []receivedRequest
}

func newReceiver() *receiver { return &receiver{statuses: make(map[string][]int)} }

func (r *receiver) script(url string, statuses ...int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statuses[url] = statuses
}

func (r *receiver) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	url := req.URL.String()
	r.requests = append(r.requests, receivedRequest{url: url, header: req.Header.Clone(), body: body})
	status := http.StatusNoContent
	if script := r.statuses[url]; len(script) > 0 {
		status = script[0]
		if len(script) > 1 {
			r.statuses[url] = script[1:]
		}
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{}, Request: req,
		Body: io.NopCloser(strings.NewReader(fmt.Sprintf("status %d", status))),
	}, nil
}

func (r *receiver) received(url string) []receivedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(r.requests), func(req receivedRequest) bool { return req.url != url })
}

type testEnv struct {
	migrator   *pgxpool.Pool
	app        *pgxpool.Pool
	keyring    *crypto.Keyring
	river      *river.Client[pgx.Tx]
	clock      *testClock
	ingest     *ingest.Service
	normalizer *ledger.Normalizer
	routes     *routing.PostgresService
	store      *delivery.PostgresQueryStore
	replays    *delivery.PostgresReplayService
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return v
	}
}

func setupEnv(t *testing.T) *testEnv {
	t.Helper()
	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres delivery integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()
	env := &testEnv{clock: &testClock{now: time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)}}
	env.migrator = must[*pgxpool.Pool](t)(db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(migratorURL), MaxConns: 4, MinConns: 1}))
	t.Cleanup(env.migrator.Close)
	if err := db.VerifyMigratorRole(ctx, env.migrator); err != nil {
		t.Fatalf("VerifyMigratorRole() error = %v", err)
	}
	env.app = must[*pgxpool.Pool](t)(db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 16, MinConns: 1}))
	t.Cleanup(env.app.Close)
	if err := db.VerifyAppRole(ctx, env.app); err != nil {
		t.Fatalf("VerifyAppRole() error = %v", err)
	}
	if err := db.VerifyDisposableTestDB(ctx, env.migrator, env.app); err != nil {
		t.Fatalf("VerifyDisposableTestDB() error = %v", err)
	}
	if err := db.MigrateUp(ctx, env.migrator, db.MigrateOptions{MigrationsFS: migrations.FS, RiverSchema: db.DefaultRiverSchema}); err != nil {
		t.Fatalf("MigrateUp() error = %v", err)
	}

	env.keyring = must[*crypto.Keyring](t)(crypto.NewSingleKeyring(1, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"))
	env.river = must[*river.Client[pgx.Tx]](t)(queue.NewInsertOnlyClient(env.app, queue.Config{Schema: db.DefaultRiverSchema}))
	env.ingest = must[*ingest.Service](t)(ingest.NewPostgresService(env.app, env.river, env.keyring, ingest.SourceCacheOptions{Now: env.clock.Now}))
	planner := must[*delivery.Planner](t)(delivery.NewPlanner(env.river))
	registry, err := ingest.NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}
	env.normalizer = must[*ledger.Normalizer](t)(ledger.NewNormalizer(env.app, registry, ledger.WithDeliveryPlanner(planner)))
	env.routes = must[*routing.PostgresService](t)(routing.NewPostgresService(env.app, env.river, env.keyring))
	env.store = must[*delivery.PostgresQueryStore](t)(delivery.NewPostgresQueryStore(env.app))
	env.replays = must[*delivery.PostgresReplayService](t)(delivery.NewPostgresReplayService(env.app, env.river))
	return env
}

func (env *testEnv) provisionTenant(t *testing.T) (tc db.TenantContext, sourceID uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	tc = db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}
	sourceID = uuid.Must(uuid.NewV7())
	slug := "dlv-" + tc.TenantID.String()[24:]
	if _, err := sqlcgen.New(env.migrator).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID: tc.TenantID, Name: "Delivery Tenant " + slug, Slug: slug, Status: "active",
	}); err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	ciphertext, keyVersion, err := env.keyring.Encrypt([]byte(sourceSecret),
		crypto.SourceSecretAAD(tc.TenantID, string(tc.Environment), sourceID, env.keyring.ActiveVersion()))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	if err := db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, sErr := sqlcgen.New(tx).CreateSource(ctx, sqlcgen.CreateSourceParams{
			ID: sourceID, TenantID: tc.TenantID, Environment: string(tc.Environment),
			Name: "stripe source", Provider: ingest.ProviderStripe, Status: "active",
			SigningSecretCiphertext: ciphertext, KeyVersion: keyVersion, ReplayWindowSeconds: 300, Config: []byte(`{}`),
		})
		return sErr
	}); err != nil {
		t.Fatalf("CreateSource() error = %v", err)
	}
	return tc, sourceID
}

func saleBody(eventID, chargeID string) []byte {
	return fmt.Appendf(nil, `{"id":%q,"object":"event","type":"charge.succeeded","created":1772359200,"livemode":false,`+
		`"data":{"object":{"id":%q,"object":"charge","amount":2450,"amount_captured":2450,"captured":true,"paid":true,"currency":"usd","status":"succeeded","created":1772359200}}}`,
		eventID, chargeID)
}

func (env *testEnv) signedHeaders(body []byte) http.Header {
	return http.Header{
		"Content-Type":         {"application/json"},
		stripe.SignatureHeader: {stripe.ComputeSignatureHeader([]byte(sourceSecret), env.clock.Now(), body)},
	}
}

// ingestSale ingests and normalizes one sale without River, normalizing twice as a redelivered job would.
func (env *testEnv) ingestSale(t *testing.T, tc db.TenantContext, sourceID uuid.UUID, body []byte) {
	t.Helper()
	args := env.ingestRaw(t, tc, sourceID, body)
	for range 2 {
		if err := env.normalizer.NormalizeRawEvent(t.Context(), args); err != nil {
			t.Fatalf("NormalizeRawEvent() error = %v", err)
		}
	}
}

// ingestRaw stores one receipt and returns its normalization job.
func (env *testEnv) ingestRaw(t *testing.T, tc db.TenantContext, sourceID uuid.UUID, body []byte) queue.NormalizeRawEventArgs {
	t.Helper()
	createdAt := env.clock.Now()
	res, err := env.ingest.Ingest(t.Context(), sourceID, env.signedHeaders(body), body)
	if err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	return queue.NormalizeRawEventArgs{
		TenantID: tc.TenantID, Environment: string(tc.Environment), SourceID: sourceID,
		RawEventID: uuid.MustParse(res.RawEventID), RawEventCreatedAt: createdAt, Provider: ingest.ProviderStripe,
	}
}

func (env *testEnv) createRoute(t *testing.T, tc db.TenantContext, in routing.CreateRouteInput) (routeID uuid.UUID, secret []byte) {
	t.Helper()
	res, err := env.routes.CreateRoute(t.Context(), tc, in)
	if err != nil {
		t.Fatalf("CreateRoute(%s) error = %v", in.Name, err)
	}
	return res.Route.ID, []byte(res.SigningSecret)
}

// deliveries returns every delivery on a route, oldest first, walking one-row pages.
func (env *testEnv) deliveries(t *testing.T, tc db.TenantContext, routeID uuid.UUID) []delivery.DeliveryRecord {
	t.Helper()
	filter := delivery.DeliveryFilter{RouteID: &routeID, Limit: 1}
	var all []delivery.DeliveryRecord
	for {
		page, err := env.store.ListDeliveries(t.Context(), tc, filter)
		if err != nil {
			t.Fatalf("ListDeliveries() error = %v", err)
		}
		all = append(all, page.Data...)
		if !page.HasMore {
			slices.Reverse(all)
			return all
		}
		cursor, err := ledger.DecodeCursor(page.NextCursor)
		if err != nil {
			t.Fatalf("DecodeCursor() error = %v", err)
		}
		filter.Cursor = &cursor
	}
}

func (env *testEnv) onlyDelivery(t *testing.T, tc db.TenantContext, routeID uuid.UUID) delivery.DeliveryRecord {
	t.Helper()
	all := env.deliveries(t, tc, routeID)
	if len(all) != 1 {
		t.Fatalf("route %s has %d deliveries, want 1", routeID, len(all))
	}
	return all[0]
}

func (env *testEnv) outcomes(t *testing.T, tc db.TenantContext, deliveryID uuid.UUID) string {
	t.Helper()
	attempts, err := env.store.ListDeliveryAttempts(t.Context(), tc, deliveryID)
	if err != nil {
		t.Fatalf("ListDeliveryAttempts() error = %v", err)
	}
	parts := make([]string, len(attempts))
	for i := range attempts {
		a := &attempts[i]
		if int(a.AttemptNumber) != i+1 {
			t.Fatalf("attempt %d has number %d", i+1, a.AttemptNumber)
		}
		status := "-"
		if a.HttpStatus != nil {
			status = fmt.Sprint(*a.HttpStatus)
		}
		parts[i] = a.Outcome + ":" + status
	}
	return strings.Join(parts, " ")
}

func (env *testEnv) newWorker(t *testing.T, opts delivery.WorkerOptions) *delivery.Worker {
	t.Helper()
	opts.Now, opts.DisableDeferralJitter = env.clock.Now, true
	return must[*delivery.Worker](t)(delivery.NewWorker(env.app, env.keyring, opts))
}

// queuedJobs counts the River jobs ever enqueued for a delivery on the delivery queue.
func (env *testEnv) queuedJobs(t *testing.T, deliveryID uuid.UUID) (n int) {
	t.Helper()
	if err := env.migrator.QueryRow(t.Context(),
		`SELECT count(*) FROM river.river_job WHERE args->>'delivery_id' = $1 AND queue = $2`,
		deliveryID.String(), queue.QueueDelivery).Scan(&n); err != nil {
		t.Fatalf("count river jobs: %v", err)
	}
	return n
}

func argsFor(d delivery.DeliveryRecord) queue.ExecuteDeliveryArgs {
	return queue.ExecuteDeliveryArgs{TenantID: d.TenantID, Environment: d.Environment, RouteID: d.RouteID, DeliveryID: d.ID}
}

func wantSnooze(t *testing.T, err error) time.Duration {
	t.Helper()
	var snooze *river.JobSnoozeError
	if !errors.As(err, &snooze) {
		t.Fatalf("error = %v, want a River snooze", err)
	}
	return snooze.Duration
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func assertSigned(t *testing.T, req receivedRequest, d delivery.DeliveryRecord, secret []byte, now time.Time) {
	t.Helper()
	if err := delivery.VerifyOutboundSignature(req.header, req.body, secret, 5*time.Minute, now); err != nil {
		t.Fatalf("VerifyOutboundSignature() error = %v", err)
	}
	if got := req.header.Get(delivery.HeaderDeliveryID); got != d.ID.String() {
		t.Fatalf("delivery ID header = %q, want %s", got, d.ID)
	}
	if got := req.header.Get(delivery.HeaderIdempotencyKey); got != d.IdempotencyKey || got != "del_"+d.ID.String() {
		t.Fatalf("idempotency key header = %q, want %q", got, d.IdempotencyKey)
	}
}

func TestDeliveryIntegration_Payout17TwoDestinationsAndWorkerRestart(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)

	rcv := newReceiver()
	rcv.script(billingURL, 503, 204)
	rcv.script(analyticsURL, 500)
	paymentsOnly := json.RawMessage(`{"event_types":["payment.*"],"currencies":["USD"],"min_amount_minor":2450}`)
	billingID, billingSecret := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Billing", DestinationURL: billingURL, Filter: paymentsOnly})
	analyticsID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Analytics", DestinationURL: analyticsURL, MaxAttempts: 2})
	unmatchedID, _ := env.createRoute(t, tc, routing.CreateRouteInput{
		Name: "Refunds", DestinationURL: "https://refunds.example.com/hooks", Filter: json.RawMessage(`{"event_types":["refund.*"]}`),
	})

	// The provider sends the USD 24.50 sale twice: 202, then 200 for the duplicate.
	srv := api.New(api.Options{Ingester: env.ingest})
	body := saleBody("evt_017", "ch_017")
	for i, want := range []int{http.StatusAccepted, http.StatusOK} {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/ingest/"+sourceID.String(), bytes.NewReader(body))
		req.Header = env.signedHeaders(body)
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("intake %d = %d (%s), want %d", i+1, rec.Code, rec.Body.String(), want)
		}
		env.clock.Advance(time.Second)
	}

	startWorker := func() *river.Client[pgx.Tx] {
		t.Helper()
		breaker := must[*delivery.PostgresBreakerStore](t)(delivery.NewPostgresBreakerStore(env.app, 0))
		w := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: breaker, BaseBackoff: time.Minute})
		// Other tests leave jobs in the shared queue. This worker must not act on them.
		workers := queue.NewWorkersWithDelivery(nil,
			func(ctx context.Context, args queue.NormalizeRawEventArgs) error {
				if args.TenantID != tc.TenantID {
					return nil
				}
				return env.normalizer.NormalizeRawEvent(ctx, args)
			},
			func(ctx context.Context, args queue.ExecuteDeliveryArgs) error {
				if args.TenantID != tc.TenantID {
					return nil
				}
				return w.ExecuteDelivery(ctx, args)
			})
		client := must[*river.Client[pgx.Tx]](t)(queue.NewWorkerClient(env.app, workers, queue.Config{
			Schema: db.DefaultRiverSchema, FetchPollInterval: 50 * time.Millisecond,
			Queues: map[string]river.QueueConfig{river.QueueDefault: {MaxWorkers: 4}, queue.QueueDelivery: {MaxWorkers: 4}},
		}))
		if err := client.Start(context.WithoutCancel(ctx)); err != nil {
			t.Fatalf("start river worker: %v", err)
		}
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := client.StopAndCancel(stopCtx); err != nil {
				t.Errorf("stop river worker: %v", err)
			}
		})
		return client
	}
	// wake waits until the delivery's job is back in River's schedule, then makes it due, which
	// stands in for River's own clock reaching the scheduled time.
	wake := func(client *river.Client[pgx.Tx], deliveryID uuid.UUID) {
		t.Helper()
		var jobID int64
		eventually(t, "snoozed river job", func() bool {
			err := env.migrator.QueryRow(ctx,
				`SELECT id FROM river.river_job WHERE args->>'delivery_id' = $1 AND state = 'scheduled'`, deliveryID.String()).Scan(&jobID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("find river job: %v", err)
			}
			return err == nil
		})
		if _, err := client.JobRetry(ctx, jobID); err != nil {
			t.Fatalf("JobRetry() error = %v", err)
		}
	}
	waitFor := func(routeID uuid.UUID, index int, status string, attempts int32) delivery.DeliveryRecord {
		t.Helper()
		var got delivery.DeliveryRecord
		eventually(t, fmt.Sprintf("delivery %d on route %s to be %s", index, routeID, status), func() bool {
			all := env.deliveries(t, tc, routeID)
			if len(all) <= index {
				return false
			}
			got = all[index]
			return got.Status == status && got.AttemptCount == attempts
		})
		return got
	}

	// Worker 1 records Billing's 503 and exhausts Analytics.
	worker1 := startWorker()
	billing := waitFor(billingID, 0, "snoozed", 1)
	analytics := waitFor(analyticsID, 0, "snoozed", 1)
	env.clock.Advance(time.Minute)
	wake(worker1, analytics.ID)
	analytics = waitFor(analyticsID, 0, "dlq", 2)
	if err := worker1.Stop(ctx); err != nil {
		t.Fatalf("stop worker 1: %v", err)
	}
	if got := env.outcomes(t, tc, billing.ID); got != "failed:503" {
		t.Fatalf("Billing attempts before restart = %q, want failed:503", got)
	}
	if got := env.outcomes(t, tc, analytics.ID); got != "failed:500 failed:500" {
		t.Fatalf("Analytics attempts = %q", got)
	}

	// Two intake requests left one receipt, one canonical sale and one ledger entry.
	for table, want := range map[string]int{"raw_events": 1, "canonical_events": 1, "ledger_entries": 1, "deliveries": 2} {
		var got int
		if err := db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM public."+table).Scan(&got)
		}); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Fatalf("%s holds %d rows, want %d", table, got, want)
		}
	}
	if got := env.deliveries(t, tc, unmatchedID); len(got) != 0 {
		t.Fatalf("unmatched route got %d deliveries", len(got))
	}

	// Worker 2 picks up Billing's retry after the restart.
	env.clock.Advance(time.Second)
	worker2 := startWorker()
	wake(worker2, billing.ID)
	billing = waitFor(billingID, 0, "delivered", 2)
	if got := env.outcomes(t, tc, billing.ID); got != "failed:503 delivered:204" {
		t.Fatalf("Billing attempts = %q", got)
	}
	billingRequests := rcv.received(billingURL)
	if len(billingRequests) != 2 {
		t.Fatalf("Billing received %d requests, want 2", len(billingRequests))
	}
	for _, req := range billingRequests {
		assertSigned(t, req, billing, billingSecret, env.clock.Now())
	}
	if !bytes.Equal(billingRequests[0].body, billingRequests[1].body) {
		t.Fatal("the retry sent a different body")
	}
	var sent map[string]any
	if err := json.Unmarshal(billingRequests[1].body, &sent); err != nil {
		t.Fatalf("unmarshal canonical body: %v", err)
	}
	if sent["external_event_id"] != "evt_017" || sent["event_type"] != "payment.succeeded" || sent["id"] != billing.CanonicalEventID.String() {
		t.Fatalf("canonical body = %s", billingRequests[1].body)
	}

	// Preview the replay: nothing is written.
	in := delivery.ReplayInput{Actor: "brz_test_ops", Reason: "analytics receiver recovered", DryRun: true}
	preview := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in))
	if !preview.DryRun || preview.EligibleCount != 1 || preview.ReplayedCount != 0 || preview.ReplayBatchID != nil ||
		len(preview.Items) != 1 || preview.Items[0].OriginalDeliveryID != analytics.ID || preview.Items[0].ReplayDeliveryID != nil {
		t.Fatalf("dry run = %+v", preview)
	}
	entry := must[delivery.DLQRecord](t)(env.store.GetDLQEntry(ctx, tc, preview.Items[0].DLQEntryID))
	if entry.Status != "open" || entry.ReplayedCount != 0 || entry.AttemptCount != 2 || len(env.deliveries(t, tc, analyticsID)) != 1 {
		t.Fatalf("dry run wrote something: entry = %+v", entry)
	}

	// Execute it: only Analytics gets a new delivery.
	rcv.script(analyticsURL, 204)
	in.DryRun = false
	replayed := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in))
	if replayed.ReplayedCount != 1 || replayed.ReplayBatchID == nil || replayed.Items[0].ReplayDeliveryID == nil {
		t.Fatalf("replay = %+v", replayed)
	}
	replay := waitFor(analyticsID, 1, "delivered", 1)
	if replay.ID != *replayed.Items[0].ReplayDeliveryID || replay.ParentDeliveryID == nil || *replay.ParentDeliveryID != analytics.ID ||
		replay.ReplayBatchID == nil || *replay.ReplayBatchID != *replayed.ReplayBatchID ||
		replay.ReplayActor != "brz_test_ops" || replay.ReplayReason != "analytics receiver recovered" ||
		replay.IdempotencyKey == analytics.IdempotencyKey {
		t.Fatalf("replay delivery = %+v", replay)
	}
	entry = must[delivery.DLQRecord](t)(env.store.GetDLQEntry(ctx, tc, entry.ID))
	if entry.Status != "replayed" || entry.ReplayedCount != 1 || entry.LastReplayedBy != "brz_test_ops" || entry.LastReplayedAt == nil {
		t.Fatalf("dlq entry after replay = %+v", entry)
	}
	if original := env.deliveries(t, tc, analyticsID)[0]; original.Status != "dlq" || original.AttemptCount != 2 {
		t.Fatalf("original Analytics delivery changed: %+v", original)
	}
	if got := env.onlyDelivery(t, tc, billingID); got.AttemptCount != 2 || !got.UpdatedAt.Equal(billing.UpdatedAt) {
		t.Fatalf("Billing changed during the replay: %+v", got)
	}
	if got := len(rcv.received(billingURL)); got != 2 {
		t.Fatalf("Billing received %d requests after the replay, want 2", got)
	}

	// Repeating the broad replay sends nothing again. Naming the entry still replays it.
	if again := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in)); len(again.Items) != 0 || again.ReplayBatchID != nil {
		t.Fatalf("second broad replay = %+v, want nothing selected", again)
	}
	in.DLQIDs = []uuid.UUID{entry.ID}
	if again := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in)); again.ReplayedCount != 1 {
		t.Fatalf("explicit replay of a replayed entry = %+v", again)
	}
	waitFor(analyticsID, 2, "delivered", 1)
	if entry = must[delivery.DLQRecord](t)(env.store.GetDLQEntry(ctx, tc, entry.ID)); entry.ReplayedCount != 2 {
		t.Fatalf("ReplayedCount = %d, want 2", entry.ReplayedCount)
	}
}

func TestDeliveryIntegration_UncertainCrashRecovery(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)
	rcv := newReceiver()
	routeID, secret := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Billing", DestinationURL: billingURL})
	lastChanceID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Last chance", DestinationURL: analyticsURL, MaxAttempts: 1})
	env.ingestSale(t, tc, sourceID, saleBody("evt_crash", "ch_crash"))
	d := env.onlyDelivery(t, tc, routeID)

	errCrash := errors.New("simulated crash")
	crashing := env.newWorker(t, delivery.WorkerOptions{
		Transport: rcv,
		BeforePersistHook: func(_ context.Context, _ uuid.UUID, attempt int32, status int) error {
			if attempt != 1 || status != http.StatusNoContent {
				t.Errorf("hook got attempt %d status %d, want 1 and 204", attempt, status)
			}
			return errCrash
		},
	})
	if err := crashing.ExecuteDelivery(ctx, argsFor(d)); !errors.Is(err, errCrash) {
		t.Fatalf("ExecuteDelivery() error = %v, want the simulated crash", err)
	}
	if got := env.onlyDelivery(t, tc, routeID); got.Status != "in_flight" || got.AttemptCount != 1 || env.outcomes(t, tc, d.ID) != "" {
		t.Fatalf("after the crash: %+v", got)
	}

	// The claim may still belong to a live worker, so a second job waits instead of guessing.
	restarted := env.newWorker(t, delivery.WorkerOptions{Transport: rcv})
	wait := wantSnooze(t, restarted.ExecuteDelivery(ctx, argsFor(d)))
	if got := env.outcomes(t, tc, d.ID); got != "" || len(rcv.received(billingURL)) != 1 {
		t.Fatalf("a possibly live attempt was judged: outcomes %q", got)
	}

	env.clock.Advance(wait)
	if err := restarted.ExecuteDelivery(ctx, argsFor(d)); err != nil {
		t.Fatalf("ExecuteDelivery() after restart error = %v", err)
	}
	got := env.onlyDelivery(t, tc, routeID)
	if got.Status != "delivered" || got.AttemptCount != 2 || !got.HasUncertainAttempt {
		t.Fatalf("recovered delivery = %+v", got)
	}
	if outcomes := env.outcomes(t, tc, d.ID); outcomes != "uncertain:- delivered:204" {
		t.Fatalf("attempts = %q", outcomes)
	}
	requests := rcv.received(billingURL)
	if len(requests) != 2 || !bytes.Equal(requests[0].body, requests[1].body) {
		t.Fatalf("receiver got %d requests, want 2 with one body", len(requests))
	}
	for _, req := range requests {
		assertSigned(t, req, d, secret, env.clock.Now())
	}
	if err := restarted.ExecuteDelivery(ctx, argsFor(d)); err != nil || len(rcv.received(billingURL)) != 2 {
		t.Fatalf("a finished delivery was sent again (error %v)", err)
	}

	// With no attempts left, an uncertain outcome goes to the DLQ without another request.
	last := env.onlyDelivery(t, tc, lastChanceID)
	if err := crashing.ExecuteDelivery(ctx, argsFor(last)); !errors.Is(err, errCrash) {
		t.Fatalf("ExecuteDelivery() error = %v, want the simulated crash", err)
	}
	env.clock.Advance(afterCrash)
	if err := restarted.ExecuteDelivery(ctx, argsFor(last)); err != nil {
		t.Fatalf("ExecuteDelivery() error = %v", err)
	}
	last = env.onlyDelivery(t, tc, lastChanceID)
	page := must[delivery.DLQPage](t)(env.store.ListDLQEntries(ctx, tc, delivery.DLQFilter{RouteID: &lastChanceID}))
	if last.Status != "dlq" || !last.HasUncertainAttempt || env.outcomes(t, tc, last.ID) != "uncertain:-" ||
		len(page.Data) != 1 || page.Data[0].FailureReason != "uncertain outcome after max attempts" || len(rcv.received(analyticsURL)) != 1 {
		t.Fatalf("exhausted uncertain delivery = %+v, dlq = %+v", last, page.Data)
	}
}

func TestDeliveryIntegration_DisabledRoutePauseResumeAndRevisionApproval(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)
	rcv := newReceiver()
	w := env.newWorker(t, delivery.WorkerOptions{Transport: rcv})
	routeID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Raw", DestinationURL: billingURL, PayloadMode: "raw", AllowRawPayload: true, MaxAttempts: 2})
	body := saleBody("evt_pause", "ch_pause")
	env.ingestSale(t, tc, sourceID, body)
	d := env.onlyDelivery(t, tc, routeID)

	run := func() error {
		t.Helper()
		return w.ExecuteDelivery(ctx, argsFor(d))
	}
	setStatus := func(status string) routing.SetStatusResult {
		t.Helper()
		return must[routing.SetStatusResult](t)(env.routes.SetRouteStatus(ctx, tc, routeID, status))
	}
	assertPaused := func() {
		t.Helper()
		if err := run(); err != nil {
			t.Fatalf("ExecuteDelivery() on an inactive route error = %v", err)
		}
		if got := env.onlyDelivery(t, tc, routeID); got.Status != "paused" || len(rcv.received(billingURL)) != 0 {
			t.Fatalf("inactive route: status %s, %d requests", got.Status, len(rcv.received(billingURL)))
		}
	}

	// Disabling pauses the pending delivery, and its queued job sends nothing.
	if res := setStatus("disabled"); res.PausedDeliveries != 1 {
		t.Fatalf("PausedDeliveries = %d, want 1", res.PausedDeliveries)
	}
	assertPaused()
	if res := setStatus("active"); res.ResumedDeliveries != 1 {
		t.Fatalf("ResumedDeliveries = %d, want 1", res.ResumedDeliveries)
	}
	// A delivery planned while its route was being disabled is still pending. The worker pauses it.
	if err := db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, err := sqlcgen.New(tx).UpdateRouteStatus(ctx, sqlcgen.UpdateRouteStatusParams{ID: routeID, Status: "disabled"})
		return err
	}); err != nil {
		t.Fatalf("UpdateRouteStatus() error = %v", err)
	}
	assertPaused()
	if res := setStatus("active"); res.ResumedDeliveries != 1 {
		t.Fatalf("ResumedDeliveries = %d, want 1", res.ResumedDeliveries)
	}

	// Editing the route does not redirect a delivery planned under revision 1.
	rcv.script(billingURL, 500)
	newURL := analyticsURL
	if r := must[routing.RouteRecord](t)(env.routes.UpdateRoute(ctx, tc, routeID, routing.UpdateRouteInput{DestinationURL: &newURL, AllowRawPayload: true})); r.CurrentRevision != 2 {
		t.Fatalf("CurrentRevision = %d, want 2", r.CurrentRevision)
	}
	wait := wantSnooze(t, run())
	if early := wantSnooze(t, run()); early > wait || len(rcv.received(billingURL)) != 1 { // a duplicate job keeps the backoff
		t.Fatalf("duplicate job: snooze %s after %s, %d requests", early, wait, len(rcv.received(billingURL)))
	}
	env.clock.Advance(wait)
	if err := run(); err != nil {
		t.Fatalf("ExecuteDelivery() final attempt error = %v", err)
	}
	if got := env.onlyDelivery(t, tc, routeID); got.Status != "dlq" || got.RouteRevision != 1 || len(rcv.received(analyticsURL)) != 0 {
		t.Fatalf("revision 1 delivery = %+v", got)
	}
	if got := rcv.received(billingURL)[0].body; !bytes.Equal(got, body) {
		t.Fatalf("raw body = %s, want the exact receipt", got)
	}

	// Replaying to revision 2 needs approval.
	in := delivery.ReplayInput{Actor: "brz_test_ops", Reason: "new endpoint", RouteID: &routeID}
	for _, dryRun := range []bool{true, false} {
		in.DryRun = dryRun
		res := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in))
		if res.EligibleCount != 0 || res.SkippedCount != 1 || res.ReplayBatchID != nil || res.Items[0].SkipReason != delivery.SkipRouteRevisionChanged {
			t.Fatalf("unapproved replay (dry_run=%t) = %+v", dryRun, res)
		}
	}
	in.AllowRevisionUpgrade = true
	setStatus("paused")
	if res := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in)); res.ReplayedCount != 0 || res.Items[0].SkipReason != delivery.SkipRouteNotActive {
		t.Fatalf("replay to a paused route = %+v", res)
	}
	setStatus("active")
	if got := len(env.deliveries(t, tc, routeID)); got != 1 {
		t.Fatalf("skipped replays created deliveries: %d", got)
	}
	in.DLQIDs = []uuid.UUID{uuid.Must(uuid.NewV7())}
	if res := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in)); len(res.Items) != 0 {
		t.Fatalf("replay of an unknown entry = %+v", res)
	}
	page := must[delivery.DLQPage](t)(env.store.ListDLQEntries(ctx, tc, delivery.DLQFilter{}))
	in.DLQIDs = []uuid.UUID{page.Data[0].ID}
	res := must[delivery.ReplayResult](t)(env.replays.ReplayDLQ(ctx, tc, in))
	if res.ReplayedCount != 1 || res.Items[0].OriginalRevision != 1 || res.Items[0].TargetRevision != 2 {
		t.Fatalf("approved replay = %+v", res)
	}
	d = must[delivery.DeliveryRecord](t)(env.store.GetDelivery(ctx, tc, *res.Items[0].ReplayDeliveryID))
	if err := run(); err != nil || d.RouteRevision != 2 || len(rcv.received(analyticsURL)) != 1 {
		t.Fatalf("approved replay delivery = %+v (error %v)", d, err)
	}

	for name, bad := range map[string]delivery.ReplayInput{
		"no actor":    {Reason: "r"},
		"no reason":   {Actor: "a", Reason: "  "},
		"long reason": {Actor: "a", Reason: strings.Repeat("é", 513)},
		"big limit":   {Actor: "a", Reason: "r", Limit: 101},
		"many ids":    {Actor: "a", Reason: "r", DLQIDs: make([]uuid.UUID, 101)},
	} {
		if _, err := env.replays.ReplayDLQ(ctx, tc, bad); !errors.Is(err, delivery.ErrInvalidReplay) {
			t.Errorf("%s: error = %v, want ErrInvalidReplay", name, err)
		}
	}
}

func TestDeliveryIntegration_TimeoutAndSSRF(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)

	var hits atomic.Int32
	loopback := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer loopback.Close()
	// The route service rejects a loopback URL, so store one directly, as if a public name now resolved
	// there. Only the worker's default transport stands in the way.
	ssrfID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Internal", DestinationURL: analyticsURL, MaxAttempts: 1})
	if err := db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := sqlcgen.New(tx).InsertRouteRevision(ctx, sqlcgen.InsertRouteRevisionParams{
			ID: uuid.Must(uuid.NewV7()), TenantID: tc.TenantID, Environment: string(tc.Environment), RouteID: ssrfID, Revision: 2,
			DestinationUrl: loopback.URL + "/?token=hunter2", PayloadMode: "canonical", Filter: json.RawMessage(`{}`), MaxAttempts: 1,
			TimeoutMs: 5000, MaxConcurrency: 1, RateLimitPerSec: 1, BreakerFailureThreshold: 1, BreakerCooldownSeconds: 1,
		}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE public.routes SET current_revision = 2 WHERE id = $1", ssrfID)
		return err
	}); err != nil {
		t.Fatalf("store loopback revision: %v", err)
	}
	slowID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Slow", DestinationURL: billingURL, TimeoutMS: 500, MaxAttempts: 1})
	env.ingestSale(t, tc, sourceID, saleBody("evt_net", "ch_net"))

	ssrf := env.onlyDelivery(t, tc, ssrfID)
	if err := env.newWorker(t, delivery.WorkerOptions{}).ExecuteDelivery(ctx, argsFor(ssrf)); err != nil {
		t.Fatalf("ExecuteDelivery() error = %v", err)
	}
	ssrf = env.onlyDelivery(t, tc, ssrfID)
	if got := env.outcomes(t, tc, ssrf.ID); got != "ssrf_blocked:-" || hits.Load() != 0 || ssrf.Status != "dlq" || strings.Contains(ssrf.LastError, "hunter2") {
		t.Fatalf("loopback delivery: outcomes %q, %d hits, %+v", got, hits.Load(), ssrf)
	}

	// Tenants can read both messages, so neither may name the address the host resolved to.
	attempts := must[[]delivery.DeliveryAttemptRecord](t)(env.store.ListDeliveryAttempts(ctx, tc, ssrf.ID))
	entries := must[delivery.DLQPage](t)(env.store.ListDLQEntries(ctx, tc, delivery.DLQFilter{RouteID: &ssrfID}))
	if want := netguard.ErrSSRFBlocked.Error(); attempts[0].ErrorMessage != want || ssrf.LastError != want ||
		len(entries.Data) != 1 || strings.Contains(entries.Data[0].FailureReason, "127.0.0.1") {
		t.Fatalf("blocked attempt error = %q, last error = %q, dlq = %+v", attempts[0].ErrorMessage, ssrf.LastError, entries.Data)
	}

	slow := env.onlyDelivery(t, tc, slowID)
	hang := roundTripper(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	if err := env.newWorker(t, delivery.WorkerOptions{Transport: hang}).ExecuteDelivery(ctx, argsFor(slow)); err != nil {
		t.Fatalf("ExecuteDelivery() error = %v", err)
	}
	if got := env.outcomes(t, tc, slow.ID); got != "timeout:-" {
		t.Fatalf("slow delivery outcomes = %q, want timeout", got)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDeliveryIntegration_PostgresBreakerStoreAndTenantIsolation(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tcA, sourceA := env.provisionTenant(t)
	tcB, _ := env.provisionTenant(t)
	routeA, _ := env.createRoute(t, tcA, routing.CreateRouteInput{
		Name: "A", DestinationURL: billingURL, MaxConcurrency: 2, BreakerFailureThreshold: 2, BreakerCooldownSeconds: 30,
	})
	routeB, _ := env.createRoute(t, tcB, routing.CreateRouteInput{Name: "B", DestinationURL: billingURL})

	const leaseTTL = 2 * time.Minute
	store := must[*delivery.PostgresBreakerStore](t)(delivery.NewPostgresBreakerStore(env.app, leaseTTL))
	policy := delivery.RoutePolicy{MaxConcurrency: 2, RateLimitPerSec: 100, BreakerFailureThreshold: 2, BreakerCooldown: 30 * time.Second}
	acquire := func(p delivery.RoutePolicy) delivery.AcquireOutcome {
		t.Helper()
		return must[delivery.AcquireOutcome](t)(store.Acquire(ctx, tcA.TenantID, string(tcA.Environment), routeA, p, env.clock.Now()))
	}
	admit := func() string {
		t.Helper()
		out := acquire(policy)
		if !out.Allowed || out.LeaseToken == "" {
			t.Fatalf("Acquire() = %+v, want admitted", out)
		}
		return out.LeaseToken
	}
	wantDeferred := func(p delivery.RoutePolicy, reason string) time.Duration {
		t.Helper()
		out := acquire(p)
		if out.Allowed || out.Reason != reason || out.RetryAfter <= 0 {
			t.Fatalf("Acquire() = %+v, want deferred for %s", out, reason)
		}
		return out.RetryAfter
	}
	release := func(token string, result delivery.ReleaseResult) {
		t.Helper()
		if err := store.Release(ctx, tcA.TenantID, string(tcA.Environment), routeA, token, result, policy, env.clock.Now()); err != nil {
			t.Fatalf("Release() error = %v", err)
		}
	}

	// Concurrent callers never exceed the limit.
	tokens := make(chan string, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			out, err := store.Acquire(ctx, tcA.TenantID, string(tcA.Environment), routeA, policy, env.clock.Now())
			if err != nil {
				t.Errorf("Acquire() error = %v", err)
			}
			if out.Allowed {
				tokens <- out.LeaseToken
			}
		})
	}
	wg.Wait()
	close(tokens)
	if len(tokens) != 2 {
		t.Fatalf("%d concurrent callers admitted, want 2", len(tokens))
	}

	// Both workers crash. Their slots come back when the leases expire.
	abandoned := <-tokens
	wantDeferred(policy, delivery.ReasonConcurrencyLimited)
	env.clock.Advance(leaseTTL)
	first, late := admit(), admit()
	release(abandoned, delivery.ReleaseFailure) // pruned: changes nothing

	// A double release counts once, so the breaker is still closed.
	release(first, delivery.ReleaseFailure)
	release(first, delivery.ReleaseFailure)
	second := admit()
	release(second, delivery.ReleaseFailure) // the second real failure opens it
	if wait := wantDeferred(policy, delivery.ReasonCircuitOpen); wait != policy.BreakerCooldown {
		t.Fatalf("RetryAfter = %s, want the full cooldown", wait)
	}
	release(late, delivery.ReleaseSuccess) // an older attempt cannot close it
	wantDeferred(policy, delivery.ReasonCircuitOpen)

	// An open breaker defers a delivery without using an attempt.
	env.ingestSale(t, tcA, sourceA, saleBody("evt_breaker", "ch_breaker"))
	d := env.onlyDelivery(t, tcA, routeA)
	rcv := newReceiver()
	w := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: store})
	wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(d)))
	if got := env.onlyDelivery(t, tcA, routeA); got.AttemptCount != 0 || got.Status != "snoozed" || got.LastError != delivery.ReasonCircuitOpen || len(rcv.received(billingURL)) != 0 {
		t.Fatalf("deferred delivery = %+v", got)
	}

	// After the cooldown exactly one probe runs. A crashed probe expires and the next one decides.
	env.clock.Advance(policy.BreakerCooldown)
	crashedProbe := admit()
	wantDeferred(policy, delivery.ReasonCircuitProbing)
	env.clock.Advance(leaseTTL)
	probe := admit()
	release(crashedProbe, delivery.ReleaseSuccess)
	wantDeferred(policy, delivery.ReasonCircuitProbing)
	release(probe, delivery.ReleaseSuccess)
	release(admit(), delivery.ReleaseSuccess)

	// The rate window is shared too.
	env.clock.Advance(time.Second)
	onePerSecond := policy
	onePerSecond.RateLimitPerSec = 1
	release(acquire(onePerSecond).LeaseToken, delivery.ReleaseAbort)
	if wait := wantDeferred(onePerSecond, delivery.ReasonRateLimited); wait > time.Second {
		t.Fatalf("RetryAfter = %s, want at most 1s", wait)
	}

	// The closed breaker lets the deferred delivery through.
	env.clock.Advance(time.Second)
	if err := w.ExecuteDelivery(ctx, argsFor(d)); err != nil {
		t.Fatalf("ExecuteDelivery() error = %v", err)
	}
	if got := env.onlyDelivery(t, tcA, routeA); got.Status != "delivered" || got.AttemptCount != 1 {
		t.Fatalf("delivery = %+v", got)
	}

	// Tenant B can neither use, release nor read anything of tenant A's.
	held := admit()
	if _, err := store.Acquire(ctx, tcB.TenantID, string(tcB.Environment), routeA, policy, env.clock.Now()); err == nil {
		t.Fatal("tenant B acquired a lease on tenant A's route")
	}
	if err := store.Release(ctx, tcB.TenantID, string(tcB.Environment), routeB, held, delivery.ReleaseSuccess, policy, env.clock.Now()); err != nil {
		t.Fatalf("Release() of a lease unknown to the tenant error = %v", err)
	}
	admit()
	wantDeferred(policy, delivery.ReasonConcurrencyLimited) // held is still counted

	otherEnv := db.TenantContext{TenantID: tcA.TenantID, Environment: db.EnvLive}
	for name, tc := range map[string]db.TenantContext{"other tenant": tcB, "other environment": otherEnv} {
		if _, err := env.store.GetDelivery(ctx, tc, d.ID); !errors.Is(err, delivery.ErrDeliveryNotFound) {
			t.Errorf("%s: GetDelivery() error = %v", name, err)
		}
		if _, err := env.store.ListDeliveryAttempts(ctx, tc, d.ID); !errors.Is(err, delivery.ErrDeliveryNotFound) {
			t.Errorf("%s: ListDeliveryAttempts() error = %v", name, err)
		}
		if _, err := env.store.GetDLQEntry(ctx, tc, d.ID); !errors.Is(err, delivery.ErrDLQEntryNotFound) {
			t.Errorf("%s: GetDLQEntry() error = %v", name, err)
		}
		if page, err := env.store.ListDeliveries(ctx, tc, delivery.DeliveryFilter{}); err != nil || len(page.Data) != 0 {
			t.Errorf("%s: ListDeliveries() = %d rows, error %v", name, len(page.Data), err)
		}
		foreign := argsFor(d)
		foreign.TenantID, foreign.Environment = tc.TenantID, string(tc.Environment)
		var canceled *river.JobCancelError
		if err := w.ExecuteDelivery(ctx, foreign); !errors.As(err, &canceled) {
			t.Errorf("%s: ExecuteDelivery() error = %v, want job cancel", name, err)
		}
	}
}

// deferringBreaker turns every attempt away for one reason.
type deferringBreaker struct {
	delivery.BreakerStore
	reason string
	before func() // optional, runs between admission and deferral
}

func (b deferringBreaker) Acquire(context.Context, uuid.UUID, string, uuid.UUID, delivery.RoutePolicy, time.Time) (delivery.AcquireOutcome, error) {
	if b.before != nil {
		b.before()
	}
	return delivery.AcquireOutcome{Reason: b.reason, RetryAfter: 30 * time.Second}, nil
}

func TestDeliveryIntegration_CircuitDeferralsEscalateToDLQ(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)
	routeID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Down", DestinationURL: billingURL})
	jitterID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Jittered", DestinationURL: billingURL})
	env.ingestSale(t, tc, sourceID, saleBody("evt_deferral", "ch_deferral"))
	d := env.onlyDelivery(t, tc, routeID)
	rcv := newReceiver()
	deferBy := func(w *delivery.Worker) {
		t.Helper()
		if wait := wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(d))); wait != 30*time.Second {
			t.Fatalf("snooze = %s, want 30s", wait)
		}
		env.clock.Advance(30 * time.Second)
	}

	// A busy route, a tenant at its in-process concurrency cap, or a route waiting on a recovery
	// probe may defer a delivery any number of times.
	for _, reason := range []string{
		delivery.ReasonConcurrencyLimited,
		delivery.ReasonTenantConcurrencyLimited,
		delivery.ReasonRateLimited,
		delivery.ReasonCircuitProbing,
	} {
		busy := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: deferringBreaker{reason: reason}, MaxCircuitDeferrals: 1})
		deferBy(busy)
		if got := env.onlyDelivery(t, tc, routeID); got.CircuitDeferralCount != 0 || got.Status != "snoozed" || got.LastError != reason {
			t.Fatalf("after a %s deferral: %+v", reason, got)
		}
	}

	// The default budget postpones nine times and dead-letters the tenth.
	down := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: deferringBreaker{reason: delivery.ReasonCircuitOpen}})
	for i := range int32(9) {
		deferBy(down)
		if got := env.onlyDelivery(t, tc, routeID); got.CircuitDeferralCount != i+1 || got.Status != "snoozed" || got.LastError != delivery.ReasonCircuitOpen {
			t.Fatalf("after circuit deferral %d: %+v", i+1, got)
		}
	}
	if err := down.ExecuteDelivery(ctx, argsFor(d)); err != nil {
		t.Fatalf("ExecuteDelivery() on the last deferral error = %v", err)
	}
	page := must[delivery.DLQPage](t)(env.store.ListDLQEntries(ctx, tc, delivery.DLQFilter{RouteID: &routeID}))
	if got := env.onlyDelivery(t, tc, routeID); got.Status != "dlq" || got.AttemptCount != 0 || len(page.Data) != 1 ||
		page.Data[0].FailureReason != "circuit_open_exhausted" || page.Data[0].AttemptCount != 0 {
		t.Fatalf("exhausted delivery = %+v, dlq = %+v", got, page.Data)
	}
	if n := len(rcv.requests); n != 0 {
		t.Fatalf("receiver got %d requests while the circuit was open", n)
	}

	// Jitter is on by default, and the stored time matches the snooze.
	d = env.onlyDelivery(t, tc, jitterID)
	jittered := must[*delivery.Worker](t)(delivery.NewWorker(env.app, env.keyring, delivery.WorkerOptions{
		Now: env.clock.Now, Breaker: deferringBreaker{reason: delivery.ReasonCircuitOpen},
	}))
	wait := wantSnooze(t, jittered.ExecuteDelivery(ctx, argsFor(d)))
	if wait < 30*time.Second || wait > time.Minute {
		t.Fatalf("jittered snooze = %s, want 30s to 60s", wait)
	}
	if got := env.onlyDelivery(t, tc, jitterID).NextAttemptAt; got == nil || got.Sub(env.clock.Now().Add(wait)).Abs() > time.Microsecond {
		t.Fatalf("next_attempt_at = %v, want %s from now", got, wait)
	}

	// A route paused in the meantime holds the delivery instead of using up its deferrals.
	env.clock.Advance(wait)
	pausing := env.newWorker(t, delivery.WorkerOptions{Breaker: deferringBreaker{reason: delivery.ReasonCircuitOpen, before: func() {
		if err := db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
			_, err := sqlcgen.New(tx).UpdateRouteStatus(ctx, sqlcgen.UpdateRouteStatusParams{ID: jitterID, Status: "paused"})
			return err
		}); err != nil {
			t.Fatalf("UpdateRouteStatus() error = %v", err)
		}
	}}})
	if err := pausing.ExecuteDelivery(ctx, argsFor(d)); err != nil {
		t.Fatalf("ExecuteDelivery() on a route being paused error = %v", err)
	}
	if got := env.onlyDelivery(t, tc, jitterID); got.Status != "paused" || got.CircuitDeferralCount != 1 {
		t.Fatalf("delivery on a paused route = %+v", got)
	}

	// Two duplicate jobs observing the same admitted deferral count only increment it once.
	dupRouteID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Dup", DestinationURL: billingURL})
	env.ingestSale(t, tc, sourceID, saleBody("evt_dup_deferral", "ch_dup_deferral"))
	dup := env.onlyDelivery(t, tc, dupRouteID)
	dupWorker := env.newWorker(t, delivery.WorkerOptions{Breaker: deferringBreaker{reason: delivery.ReasonCircuitOpen, before: func() {
		// Simulate a second duplicate job committing an open-circuit deferral after admission.
		if err := db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
			_, err := sqlcgen.New(tx).DeferDeliveryCircuitOpen(ctx, sqlcgen.DeferDeliveryCircuitOpenParams{
				ID: dup.ID, ExpectedAttemptCount: dup.AttemptCount, NextAttemptAt: env.clock.Now().Add(30 * time.Second), LastError: delivery.ReasonCircuitOpen,
			})
			return err
		}); err != nil {
			t.Fatalf("DeferDeliveryCircuitOpen() error = %v", err)
		}
	}}})
	if err := dupWorker.ExecuteDelivery(ctx, argsFor(dup)); err != nil {
		t.Fatalf("duplicate ExecuteDelivery() error = %v, want nil", err)
	}
	if got := env.onlyDelivery(t, tc, dupRouteID); got.CircuitDeferralCount != 1 {
		t.Fatalf("duplicate deferral count = %d, want 1", got.CircuitDeferralCount)
	}
}

func TestDeliveryIntegration_DeduplicatedSiblingEventsMatchCurrencyFilter(t *testing.T) {
	env := setupEnv(t)
	tc, sourceID := env.provisionTenant(t)
	routeID, _ := env.createRoute(t, tc, routing.CreateRouteInput{
		Name: "USD", DestinationURL: billingURL, Filter: json.RawMessage(`{"currencies":["USD"],"min_amount_minor":2450}`),
	})
	eurID, _ := env.createRoute(t, tc, routing.CreateRouteInput{
		Name: "EUR", DestinationURL: billingURL, Filter: json.RawMessage(`{"currencies":["EUR"]}`),
	})
	// Both events report one settlement, so only the first records a ledger entry.
	env.ingestSale(t, tc, sourceID, []byte(`{"id":"evt_pi","object":"event","type":"payment_intent.succeeded","created":1772359200,"livemode":false,`+
		`"data":{"object":{"id":"pi_sib","object":"payment_intent","amount":2450,"amount_received":2450,"currency":"usd","status":"succeeded","latest_charge":"ch_sib","created":1772359200}}}`))
	env.ingestSale(t, tc, sourceID, []byte(`{"id":"evt_ch","object":"event","type":"charge.succeeded","created":1772359200,"livemode":false,`+
		`"data":{"object":{"id":"ch_sib","object":"charge","amount":2450,"amount_captured":2450,"captured":true,"paid":true,"currency":"usd","status":"succeeded","payment_intent":"pi_sib","created":1772359200}}}`))

	var ledgerEntries int
	if err := db.WithTenantTx(t.Context(), env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM public.ledger_entries").Scan(&ledgerEntries)
	}); err != nil {
		t.Fatalf("count ledger entries: %v", err)
	}
	if got := env.deliveries(t, tc, routeID); ledgerEntries != 1 || len(got) != 2 || got[0].CanonicalEventID == got[1].CanonicalEventID {
		t.Fatalf("%d ledger entries and %d USD deliveries, want 1 and 2", ledgerEntries, len(got))
	}
	if got := env.deliveries(t, tc, eurID); len(got) != 0 {
		t.Fatalf("EUR route got %d deliveries", len(got))
	}
}

func TestDeliveryIntegration_PlansForPausedRoutes(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)
	rcv := newReceiver()
	w := env.newWorker(t, delivery.WorkerOptions{Transport: rcv})
	routeID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Billing", DestinationURL: billingURL})
	setStatus := func(status string) routing.SetStatusResult {
		t.Helper()
		return must[routing.SetStatusResult](t)(env.routes.SetRouteStatus(ctx, tc, routeID, status))
	}

	setStatus("disabled")
	env.ingestSale(t, tc, sourceID, saleBody("evt_disabled", "ch_disabled"))
	if got := env.deliveries(t, tc, routeID); len(got) != 0 {
		t.Fatalf("a disabled route got %d deliveries", len(got))
	}

	setStatus("paused")
	env.ingestSale(t, tc, sourceID, saleBody("evt_paused", "ch_paused"))
	d := env.onlyDelivery(t, tc, routeID)
	if jobs := env.queuedJobs(t, d.ID); d.Status != "paused" || jobs != 0 {
		t.Fatalf("planned while paused: status %s with %d jobs, want paused with none", d.Status, jobs)
	}
	if res := setStatus("active"); res.ResumedDeliveries != 1 || env.queuedJobs(t, d.ID) != 1 {
		t.Fatalf("resumed %d deliveries with %d jobs, want 1 and 1", res.ResumedDeliveries, env.queuedJobs(t, d.ID))
	}
	if err := w.ExecuteDelivery(ctx, argsFor(d)); err != nil {
		t.Fatalf("ExecuteDelivery() error = %v", err)
	}
	if got := env.onlyDelivery(t, tc, routeID); got.Status != "delivered" || len(rcv.received(billingURL)) != 1 {
		t.Fatalf("resumed delivery = %+v", got)
	}

	// A status change that commits after the planner listed the route as paused still decides the plan.
	for i, status := range []string{"active", "disabled"} {
		setStatus("paused")
		before := len(env.deliveries(t, tc, routeID))
		args := env.ingestRaw(t, tc, sourceID, saleBody(fmt.Sprintf("evt_race_%d", i), fmt.Sprintf("ch_race_%d", i)))
		planned := make(chan error, 1)
		if err := db.WithTenantTx(ctx, env.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
			if _, err := sqlcgen.New(tx).UpdateRouteStatus(txCtx, sqlcgen.UpdateRouteStatusParams{ID: routeID, Status: status}); err != nil {
				return err
			}
			go func() { planned <- env.normalizer.NormalizeRawEvent(ctx, args) }()
			eventually(t, "the planner to wait for the route lock", func() bool {
				var waiting bool
				if err := env.migrator.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)").Scan(&waiting); err != nil {
					t.Fatalf("read pg_locks: %v", err)
				}
				return waiting
			})
			return nil
		}); err != nil {
			t.Fatalf("UpdateRouteStatus(%s) error = %v", status, err)
		}
		if err := <-planned; err != nil {
			t.Fatalf("NormalizeRawEvent() during a change to %s error = %v", status, err)
		}
		after := env.deliveries(t, tc, routeID)
		if status == "disabled" {
			if len(after) != before {
				t.Fatalf("a route disabled during planning got %d new deliveries", len(after)-before)
			}
			continue
		}
		if len(after) != before+1 || after[before].Status != "pending" || env.queuedJobs(t, after[before].ID) != 1 {
			t.Fatalf("planned during a resume: %+v, want one pending delivery with one job", after[before:])
		}
	}
}

func TestDeliveryIntegration_LiveRouteLimitsAndSharedRouteLock(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(t)
	rcv := newReceiver()
	rcv.script(billingURL, 500, 204)
	routeID, _ := env.createRoute(t, tc, routing.CreateRouteInput{Name: "Billing", DestinationURL: billingURL, MaxConcurrency: 2})
	env.ingestSale(t, tc, sourceID, saleBody("evt_limits", "ch_limits"))
	d := env.onlyDelivery(t, tc, routeID)

	// Another attempt already holds one slot.
	store := delivery.NewMemoryBreakerStore()
	policy := delivery.RoutePolicy{MaxConcurrency: 2, RateLimitPerSec: 100, BreakerFailureThreshold: 5, BreakerCooldown: time.Minute}
	if held := must[delivery.AcquireOutcome](t)(store.Acquire(ctx, tc.TenantID, string(tc.Environment), routeID, policy, env.clock.Now())); !held.Allowed {
		t.Fatalf("Acquire() = %+v, want admitted", held)
	}
	w := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: store})
	capped := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: store, PerRouteConcurrencyCap: 1})
	for _, limited := range []struct {
		name           string
		maxConcurrency int32
		worker         *delivery.Worker
	}{
		{"route limit lowered after planning", 1, w},
		{"worker cap below the route limit", 2, capped},
	} {
		must[routing.RouteRecord](t)(env.routes.UpdateRoute(ctx, tc, routeID, routing.UpdateRouteInput{MaxConcurrency: &limited.maxConcurrency}))
		env.clock.Advance(wantSnooze(t, limited.worker.ExecuteDelivery(ctx, argsFor(d))))
		if got := env.onlyDelivery(t, tc, routeID); got.RouteRevision != 1 || got.AttemptCount != 0 || got.LastError != delivery.ReasonConcurrencyLimited {
			t.Fatalf("%s: %+v", limited.name, got)
		}
	}

	// Another worker holding the shared route lock blocks neither a failed attempt nor a successful one.
	if err := db.WithTenantTx(ctx, env.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := sqlcgen.New(tx).GetRouteByIDForShare(txCtx, routeID); err != nil {
			return err
		}
		runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		env.clock.Advance(wantSnooze(t, w.ExecuteDelivery(runCtx, argsFor(d))))
		return w.ExecuteDelivery(runCtx, argsFor(d))
	}); err != nil {
		t.Fatalf("ExecuteDelivery() beside another route lock holder error = %v", err)
	}
	if got := env.outcomes(t, tc, d.ID); got != "failed:500 delivered:204" {
		t.Fatalf("attempts = %q", got)
	}
}

func TestDeliveryIntegration_BusyRoutePacingIsolatesOtherTenant(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tcA, sourceA := env.provisionTenant(t)
	tcB, sourceB := env.provisionTenant(t)

	slowRouteID, _ := env.createRoute(t, tcA, routing.CreateRouteInput{
		Name: "SlowA", DestinationURL: billingURL, MaxConcurrency: 2, RateLimitPerSec: 100,
	})
	fastRouteID, _ := env.createRoute(t, tcB, routing.CreateRouteInput{
		Name: "FastB", DestinationURL: analyticsURL, MaxConcurrency: 2, RateLimitPerSec: 100,
	})

	for i := range 6 {
		env.ingestSale(t, tcA, sourceA, saleBody(fmt.Sprintf("evt_slow_%d", i), fmt.Sprintf("ch_slow_%d", i)))
	}
	env.ingestSale(t, tcB, sourceB, saleBody("evt_fast_b", "ch_fast_b"))

	// Hold both concurrency slots on tenant A's route so its backlog gets deferred.
	store := delivery.NewMemoryBreakerStore()
	policy := delivery.RoutePolicy{MaxConcurrency: 2, RateLimitPerSec: 100, BreakerFailureThreshold: 5, BreakerCooldown: time.Minute}
	for range 2 {
		if out := must[delivery.AcquireOutcome](t)(store.Acquire(ctx, tcA.TenantID, string(tcA.Environment), slowRouteID, policy, env.clock.Now())); !out.Allowed {
			t.Fatalf("Acquire() = %+v, want admitted", out)
		}
	}

	rcv := newReceiver()
	w := env.newWorker(t, delivery.WorkerOptions{Transport: rcv, Breaker: store})

	var waits []time.Duration
	for _, d := range env.deliveries(t, tcA, slowRouteID) {
		waits = append(waits, wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(d))))
	}
	for i := 1; i < len(waits); i++ {
		if waits[i] <= waits[i-1] {
			t.Fatalf("busy route deferrals not strictly paced: %v", waits)
		}
	}

	// Tenant B delivers immediately on the same worker without being delayed by tenant A's backlog.
	fastDelivery := env.onlyDelivery(t, tcB, fastRouteID)
	if err := w.ExecuteDelivery(ctx, argsFor(fastDelivery)); err != nil {
		t.Fatalf("tenant B ExecuteDelivery() error = %v", err)
	}
	if got := env.onlyDelivery(t, tcB, fastRouteID); got.Status != "delivered" || len(rcv.received(analyticsURL)) != 1 {
		t.Fatalf("tenant B delivery = %+v, received = %d", got, len(rcv.received(analyticsURL)))
	}
}

func TestDeliveryIntegration_PerTenantCapIsolatesTwoSlowRoutes(t *testing.T) {
	env := setupEnv(t)
	ctx := t.Context()
	tcA, sourceA := env.provisionTenant(t)
	tcB, sourceB := env.provisionTenant(t)

	const fastSiblingURL = "https://sibling-a.example.com/hooks"
	const tenantBURL = "https://tenant-b.example.com/hooks"
	routeA1, _ := env.createRoute(t, tcA, routing.CreateRouteInput{Name: "SlowA1", DestinationURL: billingURL, MaxConcurrency: 4, TimeoutMS: 2000})
	routeA2, _ := env.createRoute(t, tcA, routing.CreateRouteInput{Name: "SlowA2", DestinationURL: analyticsURL, MaxConcurrency: 4, TimeoutMS: 2000})
	routeA3, _ := env.createRoute(t, tcA, routing.CreateRouteInput{Name: "FastA3", DestinationURL: fastSiblingURL, MaxConcurrency: 4, TimeoutMS: 2000})
	routeB, _ := env.createRoute(t, tcB, routing.CreateRouteInput{Name: "FastB", DestinationURL: tenantBURL, MaxConcurrency: 4, TimeoutMS: 2000})

	for i := range 4 {
		env.ingestSale(t, tcA, sourceA, saleBody(fmt.Sprintf("evt_ta_%d", i), fmt.Sprintf("ch_ta_%d", i)))
	}
	env.ingestSale(t, tcB, sourceB, saleBody("evt_tb_1", "ch_tb_1"))

	inFlightA1 := make(chan struct{}, 8)
	inFlightA2 := make(chan struct{}, 8)
	releaseA1 := make(chan struct{})
	releaseA2 := make(chan struct{})
	var hitsA3, hitsB atomic.Int32
	transport := roundTripper(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "tenant-b.example.com":
			hitsB.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
		case "sibling-a.example.com":
			hitsA3.Add(1)
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
		case "billing.example.com":
			select {
			case inFlightA1 <- struct{}{}:
			default:
			}
			select {
			case <-releaseA1:
				return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		default:
			select {
			case inFlightA2 <- struct{}{}:
			default:
			}
			select {
			case <-releaseA2:
				return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(nil))}, nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
	})

	// PerRouteConcurrencyCap=2, PerTenantConcurrencyCap=3: one slow route (routeA1 at 2/2) leaves
	// headroom for tenant A's healthy sibling route (routeA3), while two slow routes (2 on routeA1
	// + 1 on routeA2 = 3) hit the tenant cap and leave slots for tenant B.
	w := env.newWorker(t, delivery.WorkerOptions{
		Transport:               transport,
		PerRouteConcurrencyCap:  2,
		PerTenantConcurrencyCap: 3,
	})

	dA1 := env.deliveries(t, tcA, routeA1)
	dA2 := env.deliveries(t, tcA, routeA2)
	dA3 := env.deliveries(t, tcA, routeA3)

	var wgA1, wgA2 sync.WaitGroup
	errs := make(chan error, 3)
	waitInFlight := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case err := <-errs:
			t.Fatalf("slow delivery returned before reaching receiver: %v", err)
		}
	}
	for _, d := range dA1[:2] {
		wgA1.Go(func() { errs <- w.ExecuteDelivery(ctx, argsFor(d)) })
	}
	waitInFlight(inFlightA1)
	waitInFlight(inFlightA1)

	// While routeA1 is at its route cap (2/2), tenant A still has 1 slot under its tenant cap (3),
	// so sibling routeA3 delivers immediately while routeA1 defers at concurrency_limited.
	wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(dA1[2])))
	if got := env.deliveries(t, tcA, routeA1)[2]; got.AttemptCount != 0 || got.Status != "snoozed" || got.LastError != delivery.ReasonConcurrencyLimited {
		t.Fatalf("routeA1 third delivery = %+v, want snoozed concurrency_limited", got)
	}
	if err := w.ExecuteDelivery(ctx, argsFor(dA3[0])); err != nil {
		t.Fatalf("sibling routeA3 ExecuteDelivery() error = %v", err)
	}
	if got := env.deliveries(t, tcA, routeA3)[0]; got.Status != "delivered" || hitsA3.Load() != 1 {
		t.Fatalf("sibling routeA3 delivery = %+v, hits = %d", got, hitsA3.Load())
	}

	// Start a third slow delivery for tenant A on routeA2, filling PerTenantConcurrencyCap=3.
	wgA2.Go(func() { errs <- w.ExecuteDelivery(ctx, argsFor(dA2[0])) })
	waitInFlight(inFlightA2)

	// Deliveries on both routeA2 and routeA3 (neither at its own route cap) now hit the tenant cap
	// and share one tenant pacer, receiving strictly increasing slots.
	waitA2 := wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(dA2[1])))
	waitA3 := wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(dA3[1])))
	if waitA3 <= waitA2 {
		t.Fatalf("tenant-capped deferrals across two routes did not share pacer: routeA2=%v, routeA3=%v", waitA2, waitA3)
	}
	if got := env.deliveries(t, tcA, routeA2)[1]; got.AttemptCount != 0 || got.Status != "snoozed" || got.LastError != delivery.ReasonTenantConcurrencyLimited {
		t.Fatalf("routeA2 tenant-capped delivery = %+v", got)
	}
	if got := env.deliveries(t, tcA, routeA3)[1]; got.AttemptCount != 0 || got.Status != "snoozed" || got.LastError != delivery.ReasonTenantConcurrencyLimited {
		t.Fatalf("routeA3 tenant-capped delivery = %+v", got)
	}
	// A delivery on routeA1 (already at its route cap) still reports concurrency_limited rather
	// than tenant_concurrency_limited, verifying the route breaker runs before the tenant slot.
	wantSnooze(t, w.ExecuteDelivery(ctx, argsFor(dA1[3])))
	if got := env.deliveries(t, tcA, routeA1)[3]; got.AttemptCount != 0 || got.Status != "snoozed" || got.LastError != delivery.ReasonConcurrencyLimited {
		t.Fatalf("routeA1 fourth delivery = %+v, want snoozed concurrency_limited", got)
	}

	// Tenant B delivers immediately on the same worker while tenant A is at its tenant cap.
	dB := env.onlyDelivery(t, tcB, routeB)
	if err := w.ExecuteDelivery(ctx, argsFor(dB)); err != nil {
		t.Fatalf("tenant B ExecuteDelivery() error = %v", err)
	}
	if got := env.onlyDelivery(t, tcB, routeB); got.Status != "delivered" || hitsB.Load() != 1 {
		t.Fatalf("tenant B delivery = %+v, hits = %d", got, hitsB.Load())
	}

	close(releaseA2)
	wgA2.Wait()
	close(releaseA1)
	wgA1.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("tenant A in-flight ExecuteDelivery() error = %v", err)
		}
	}
}
