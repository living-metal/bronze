package routing_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/netguard"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/routing"
)

const testDestination = "https://receiver.example.com/hooks"

type routingTestEnv struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	keyring  *crypto.Keyring
	river    *river.Client[pgx.Tx]
}

func setupRoutingIntegrationEnv(t *testing.T) routingTestEnv {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres routing integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()
	migratorPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(migratorURL), MaxConns: 4, MinConns: 1})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	t.Cleanup(migratorPool.Close)
	if roleErr := db.VerifyMigratorRole(ctx, migratorPool); roleErr != nil {
		t.Fatalf("VerifyMigratorRole() error = %v", roleErr)
	}

	appPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 8, MinConns: 1})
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

	keyring, err := crypto.NewSingleKeyring(1, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("NewSingleKeyring() error = %v", err)
	}
	riverClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}
	return routingTestEnv{migrator: migratorPool, app: appPool, keyring: keyring, river: riverClient}
}

func (env routingTestEnv) newService(t *testing.T, inserter routing.RiverInserter) *routing.PostgresService {
	t.Helper()
	svc, err := routing.NewPostgresService(env.app, inserter, env.keyring)
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}
	return svc
}

func (env routingTestEnv) inTenantTx(ctx context.Context, t *testing.T, tc db.TenantContext, fn func(ctx context.Context, tx pgx.Tx) error) {
	t.Helper()
	if err := db.WithTenantTx(ctx, env.app, tc, fn); err != nil {
		t.Fatalf("tenant tx error = %v", err)
	}
}

// provisionTenant creates a tenant and one active stripe source.
func (env routingTestEnv) provisionTenant(ctx context.Context, t *testing.T) (tc db.TenantContext, sourceID uuid.UUID) {
	t.Helper()
	tc = db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}
	sourceID = uuid.Must(uuid.NewV7())
	slug := "rtg-" + tc.TenantID.String()[24:]
	if _, err := sqlcgen.New(env.migrator).CreateTenant(ctx, sqlcgen.CreateTenantParams{
		ID: tc.TenantID, Name: "Routing Tenant " + slug, Slug: slug, Status: "active",
	}); err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	ciphertext, keyVersion, err := env.keyring.Encrypt([]byte("synthetic_source_secret"),
		crypto.SourceSecretAAD(tc.TenantID, string(tc.Environment), sourceID, env.keyring.ActiveVersion()))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	env.inTenantTx(ctx, t, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, sErr := sqlcgen.New(tx).CreateSource(ctx, sqlcgen.CreateSourceParams{
			ID:                      sourceID,
			TenantID:                tc.TenantID,
			Environment:             string(tc.Environment),
			Name:                    "stripe source",
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ciphertext,
			KeyVersion:              keyVersion,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		})
		return sErr
	})
	return tc, sourceID
}

// insertRawEvent persists a stripe fixture as a raw event ready for normalization.
func (env routingTestEnv) insertRawEvent(ctx context.Context, t *testing.T, tc db.TenantContext, sourceID uuid.UUID, fixture string) queue.NormalizeRawEventArgs {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "adapter", "stripe", "testdata", fixture))
	if err != nil {
		t.Fatalf("read stripe fixture %s: %v", fixture, err)
	}
	return env.insertRawPayload(ctx, t, tc, sourceID, payload)
}

func (env routingTestEnv) insertRawPayload(ctx context.Context, t *testing.T, tc db.TenantContext, sourceID uuid.UUID, payload []byte) queue.NormalizeRawEventArgs {
	t.Helper()
	var envelope struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if jsonErr := json.Unmarshal(payload, &envelope); jsonErr != nil {
		t.Fatalf("decode stripe payload: %v", jsonErr)
	}
	args := queue.NormalizeRawEventArgs{
		TenantID:          tc.TenantID,
		Environment:       string(tc.Environment),
		SourceID:          sourceID,
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: time.Now().UTC().Truncate(time.Microsecond),
		Provider:          ingest.ProviderStripe,
	}
	digest := sha256.Sum256(payload)
	env.inTenantTx(ctx, t, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, rawErr := sqlcgen.New(tx).InsertRawEvent(ctx, sqlcgen.InsertRawEventParams{
			ID:                args.RawEventID,
			CreatedAt:         args.RawEventCreatedAt,
			TenantID:          tc.TenantID,
			Environment:       string(tc.Environment),
			SourceID:          sourceID,
			ExternalEventID:   envelope.ID,
			Provider:          ingest.ProviderStripe,
			ProviderEventType: envelope.Type,
			Headers:           json.RawMessage(`{}`),
			Payload:           payload,
			PayloadSha256:     digest[:],
			ContentType:       "application/json",
		})
		return rawErr
	})
	return args
}

func (env routingTestEnv) normalizer(t *testing.T, planner ledger.DeliveryPlanner) *ledger.Normalizer {
	t.Helper()
	registry, err := ingest.NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}
	n, err := ledger.NewNormalizer(env.app, registry, ledger.WithDeliveryPlanner(planner))
	if err != nil {
		t.Fatalf("NewNormalizer() error = %v", err)
	}
	return n
}

func (env routingTestEnv) deliveryStatuses(ctx context.Context, t *testing.T, tc db.TenantContext, routeID uuid.UUID) map[uuid.UUID]string {
	t.Helper()
	statuses := map[uuid.UUID]string{}
	env.inTenantTx(ctx, t, tc, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, status FROM public.deliveries WHERE route_id = $1`, routeID)
		if err != nil {
			return err
		}
		var id uuid.UUID
		var status string
		_, err = pgx.ForEachRow(rows, []any{&id, &status}, func() error {
			statuses[id] = status
			return nil
		})
		return err
	})
	return statuses
}

// enqueuedDeliveries returns the delivery IDs of every delivery.execute job for a route on the delivery queue.
func (env routingTestEnv) enqueuedDeliveries(ctx context.Context, t *testing.T, routeID uuid.UUID) []string {
	t.Helper()
	rows, err := env.app.Query(ctx,
		`SELECT args->>'delivery_id' FROM river.river_job WHERE kind = $1 AND args->>'route_id' = $2 AND queue = $3`,
		queue.ExecuteDeliveryKind, routeID.String(), queue.QueueDelivery)
	if err != nil {
		t.Fatalf("query river jobs: %v", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("collect river jobs: %v", err)
	}
	return ids
}

type plannerFunc func(ctx context.Context, tx pgx.Tx, tc db.TenantContext, event domain.CanonicalEvent, entries []domain.LedgerEntry) error

func (f plannerFunc) PlanDeliveries(ctx context.Context, tx pgx.Tx, tc db.TenantContext, event domain.CanonicalEvent, entries []domain.LedgerEntry) error {
	return f(ctx, tx, tc, event, entries)
}

func planWithStatus(route routing.RouteRecord, status string) plannerFunc {
	return func(ctx context.Context, tx pgx.Tx, tc db.TenantContext, event domain.CanonicalEvent, _ []domain.LedgerEntry) error {
		id := uuid.Must(uuid.NewV7())
		_, err := sqlcgen.New(tx).InsertDeliveryIfNotExists(ctx, sqlcgen.InsertDeliveryIfNotExistsParams{
			ID:                id,
			TenantID:          tc.TenantID,
			Environment:       string(tc.Environment),
			RouteID:           route.ID,
			RouteRevision:     route.CurrentRevision,
			CanonicalEventID:  event.ID,
			RawEventID:        event.RawEventID,
			RawEventCreatedAt: event.RawEventCreatedAt,
			IdempotencyKey:    id.String(),
			Status:            status,
			MaxAttempts:       route.MaxAttempts,
		})
		return err
	}
}

// hookInserter enqueues through the real client, then runs after with the 1-based call number.
type hookInserter struct {
	routing.RiverInserter
	calls int
	after func(ctx context.Context, tx pgx.Tx, call int) error
}

func (h *hookInserter) InsertManyTx(ctx context.Context, tx pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error) {
	h.calls++
	results, err := h.RiverInserter.InsertManyTx(ctx, tx, params)
	if err != nil {
		return nil, err
	}
	return results, h.after(ctx, tx, h.calls)
}

func TestRoutingIntegration_CRUDRevisionsRotationAndPauseResume(t *testing.T) {
	env := setupRoutingIntegrationEnv(t)
	ctx := t.Context()
	svc := env.newService(t, env.river)
	tenantA, sourceA := env.provisionTenant(ctx, t)
	tenantB, _ := env.provisionTenant(ctx, t)

	created, err := svc.CreateRoute(ctx, tenantA, routing.CreateRouteInput{
		Name:           "  billing  ",
		DestinationURL: testDestination,
		Filter:         json.RawMessage(`{"currencies":["usd","USD"]}`),
	})
	if err != nil {
		t.Fatalf("CreateRoute() error = %v", err)
	}
	routeID := created.Route.ID

	t.Run("create", func(t *testing.T) {
		if !strings.HasPrefix(created.SigningSecret, "brz_sig_") {
			t.Error("CreateRoute() signing secret lacks brz_sig_ prefix")
		}
		r := created.Route
		if r.Name != "billing" || r.Status != routing.StatusActive || r.PayloadMode != routing.PayloadModeCanonical ||
			r.CurrentRevision != 1 || r.HasSecondarySecret || r.SecretRotatedAt != nil {
			t.Errorf("CreateRoute() route = %+v", r)
		}
		if got := [...]int32{r.MaxAttempts, r.TimeoutMS, r.MaxConcurrency, r.RateLimitPerSec, r.BreakerFailureThreshold, r.BreakerCooldownSeconds}; got != [...]int32{10, 10000, 10, 100, 5, 30} {
			t.Errorf("CreateRoute() default settings = %v", got)
		}
		filter, fErr := routing.ParseAndValidateFilter(r.Filter)
		if fErr != nil || !slices.Equal(filter.Currencies, []string{"USD"}) {
			t.Errorf("CreateRoute() filter = %s, error = %v", r.Filter, fErr)
		}

		var logs strings.Builder
		slog.New(slog.NewJSONHandler(&logs, nil)).InfoContext(ctx, "created", slog.Any("result", created))
		if strings.Contains(fmt.Sprintf("%v %+v %#v", created, created, created)+logs.String(), created.SigningSecret) {
			t.Error("CreateRouteResult leaks the signing secret through fmt or slog")
		}

		got, gErr := svc.GetRoute(ctx, tenantA, routeID)
		if gErr != nil {
			t.Fatalf("GetRoute() error = %v", gErr)
		}
		encoded, jErr := json.Marshal(got)
		if jErr != nil {
			t.Fatalf("Marshal(route) error = %v", jErr)
		}
		if strings.Contains(string(encoded), created.SigningSecret) || strings.Contains(string(encoded), "ciphertext") {
			t.Error("GetRoute() exposes signing secret material")
		}

		revisions, rErr := svc.ListRouteRevisions(ctx, tenantA, routeID)
		if rErr != nil || len(revisions) != 1 || revisions[0].Revision != 1 || revisions[0].DestinationURL != testDestination {
			t.Errorf("ListRouteRevisions() = %+v, error = %v", revisions, rErr)
		}
	})

	t.Run("invalid input", func(t *testing.T) {
		valid := routing.CreateRouteInput{Name: "x", DestinationURL: testDestination}
		for name, mutate := range map[string]func(*routing.CreateRouteInput){
			"blank name":     func(in *routing.CreateRouteInput) { in.Name = "  " },
			"long name":      func(in *routing.CreateRouteInput) { in.Name = strings.Repeat("é", 129) },
			"NUL name":       func(in *routing.CreateRouteInput) { in.Name = "a\x00b" },
			"scheme":         func(in *routing.CreateRouteInput) { in.DestinationURL = "ftp://receiver.example.com" },
			"no host":        func(in *routing.CreateRouteInput) { in.DestinationURL = "https://:443/hooks" },
			"credentials":    func(in *routing.CreateRouteInput) { in.DestinationURL = "https://u:hunter2@receiver.example.com" },
			"empty fragment": func(in *routing.CreateRouteInput) { in.DestinationURL = testDestination + "#" },
			"long URL": func(in *routing.CreateRouteInput) {
				in.DestinationURL = testDestination + "/" + strings.Repeat("a", 2048)
			},
			"payload mode": func(in *routing.CreateRouteInput) { in.PayloadMode = "xml" },
			"filter":       func(in *routing.CreateRouteInput) { in.Filter = json.RawMessage(`{"unknown":1}`) },
			"max attempts": func(in *routing.CreateRouteInput) { in.MaxAttempts = 51 },
			"timeout":      func(in *routing.CreateRouteInput) { in.TimeoutMS = 499 },
			"concurrency":  func(in *routing.CreateRouteInput) { in.MaxConcurrency = 257 },
			"rate limit":   func(in *routing.CreateRouteInput) { in.RateLimitPerSec = -1 },
			"threshold":    func(in *routing.CreateRouteInput) { in.BreakerFailureThreshold = 101 },
			"cooldown":     func(in *routing.CreateRouteInput) { in.BreakerCooldownSeconds = 3601 },
		} {
			input := valid
			mutate(&input)
			_, cErr := svc.CreateRoute(ctx, tenantA, input)
			if !errors.Is(cErr, routing.ErrInvalidRoute) {
				t.Errorf("CreateRoute(%s) error = %v, want ErrInvalidRoute", name, cErr)
			} else if strings.Contains(cErr.Error(), "hunter2") {
				t.Errorf("CreateRoute(%s) error echoes URL credentials", name)
			}
		}

		for _, blocked := range []string{"http://127.0.0.1/hook", "http://169.254.169.254/", "http://localhost/hook"} {
			input := valid
			input.DestinationURL = blocked
			if _, cErr := svc.CreateRoute(ctx, tenantA, input); !errors.Is(cErr, routing.ErrInvalidRoute) || !errors.Is(cErr, netguard.ErrSSRFBlocked) {
				t.Errorf("CreateRoute(%s) error = %v, want ErrInvalidRoute and ErrSSRFBlocked", blocked, cErr)
			}
			if _, uErr := svc.UpdateRoute(ctx, tenantA, routeID, routing.UpdateRouteInput{DestinationURL: &blocked}); !errors.Is(uErr, routing.ErrInvalidRoute) || !errors.Is(uErr, netguard.ErrSSRFBlocked) {
				t.Errorf("UpdateRoute(%s) error = %v, want ErrInvalidRoute and ErrSSRFBlocked", blocked, uErr)
			}
		}
	})

	t.Run("update", func(t *testing.T) {
		newURL, newTimeout := "https://receiver.example.com/v2", int32(5000)
		updated, uErr := svc.UpdateRoute(ctx, tenantA, routeID, routing.UpdateRouteInput{DestinationURL: &newURL, TimeoutMS: &newTimeout})
		if uErr != nil {
			t.Fatalf("UpdateRoute() error = %v", uErr)
		}
		if updated.CurrentRevision != 2 || updated.DestinationURL != newURL || updated.TimeoutMS != newTimeout ||
			updated.Name != "billing" || updated.MaxAttempts != 10 || string(updated.Filter) != string(created.Route.Filter) {
			t.Errorf("UpdateRoute() = %+v", updated)
		}

		zero := int32(0)
		if _, badErr := svc.UpdateRoute(ctx, tenantA, routeID, routing.UpdateRouteInput{MaxAttempts: &zero}); !errors.Is(badErr, routing.ErrInvalidRoute) {
			t.Errorf("UpdateRoute(max_attempts=0) error = %v, want ErrInvalidRoute", badErr)
		}

		revisions, rErr := svc.ListRouteRevisions(ctx, tenantA, routeID)
		if rErr != nil || len(revisions) != 2 {
			t.Fatalf("ListRouteRevisions() = %+v, error = %v, want 2 revisions", revisions, rErr)
		}
		if revisions[0].Revision != 2 || revisions[0].DestinationURL != newURL || revisions[0].TimeoutMS != newTimeout {
			t.Errorf("revision 2 = %+v", revisions[0])
		}
		if revisions[1].Revision != 1 || revisions[1].DestinationURL != testDestination || revisions[1].TimeoutMS != 10000 {
			t.Errorf("revision 1 changed: %+v", revisions[1])
		}
	})

	t.Run("rotate secret", func(t *testing.T) {
		rotated, rErr := svc.RotateRouteSecret(ctx, tenantA, routeID)
		if rErr != nil {
			t.Fatalf("RotateRouteSecret() error = %v", rErr)
		}
		if !strings.HasPrefix(rotated.SigningSecret, "brz_sig_") || rotated.SigningSecret == created.SigningSecret {
			t.Error("RotateRouteSecret() did not return a new brz_sig_ secret")
		}
		if !rotated.Route.HasSecondarySecret || rotated.Route.SecretRotatedAt == nil || rotated.Route.CurrentRevision != 2 {
			t.Errorf("RotateRouteSecret() route = %+v", rotated.Route)
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", rotated, rotated, rotated), rotated.SigningSecret) {
			t.Error("RotateSecretResult leaks the signing secret through fmt")
		}

		var row sqlcgen.Route
		env.inTenantTx(ctx, t, tenantA, func(txCtx context.Context, tx pgx.Tx) error {
			var gErr error
			row, gErr = sqlcgen.New(tx).GetRouteByID(txCtx, routeID)
			return gErr
		})
		if row.SecondaryKeyVersion == nil {
			t.Fatal("secondary key version is NULL after rotation")
		}
		decrypt := func(version int32, ciphertext []byte) string {
			plaintext, dErr := env.keyring.Decrypt(version, ciphertext,
				crypto.RouteSecretAAD(tenantA.TenantID, string(tenantA.Environment), routeID, version))
			if dErr != nil {
				t.Fatalf("Decrypt() error = %v", dErr)
			}
			return string(plaintext)
		}
		if decrypt(row.KeyVersion, row.SigningSecretCiphertext) != rotated.SigningSecret {
			t.Error("primary ciphertext does not decrypt to the new secret")
		}
		if decrypt(*row.SecondaryKeyVersion, row.SecondarySecretCiphertext) != created.SigningSecret {
			t.Error("secondary ciphertext does not decrypt to the previous secret")
		}
	})

	t.Run("pause and resume", func(t *testing.T) {
		route, gErr := svc.GetRoute(ctx, tenantA, routeID)
		if gErr != nil {
			t.Fatalf("GetRoute() error = %v", gErr)
		}
		for fixture, status := range map[string]string{
			"04_payment_intent_succeeded.json": "pending",
			"24_account_updated.json":          "snoozed",
			"22_payout_paid.json":              "in_flight",
			"21_payout_created.json":           "delivered",
		} {
			args := env.insertRawEvent(ctx, t, tenantA, sourceA, fixture)
			if nErr := env.normalizer(t, planWithStatus(route, status)).NormalizeRawEvent(ctx, args); nErr != nil {
				t.Fatalf("NormalizeRawEvent(%s) error = %v", fixture, nErr)
			}
		}
		before := env.deliveryStatuses(ctx, t, tenantA, routeID)
		if len(before) != 4 {
			t.Fatalf("seeded deliveries = %v, want 4", before)
		}
		// assertStatuses checks that only pending and snoozed deliveries moved, and to want.
		assertStatuses := func(want string) {
			t.Helper()
			for id, status := range env.deliveryStatuses(ctx, t, tenantA, routeID) {
				expected := before[id]
				if expected == "pending" || expected == "snoozed" {
					expected = want
				}
				if status != expected {
					t.Errorf("delivery seeded %s is %s, want %s", before[id], status, expected)
				}
			}
		}

		disabled, dErr := svc.SetRouteStatus(ctx, tenantA, routeID, routing.StatusDisabled)
		if dErr != nil || disabled.Route.Status != routing.StatusDisabled || disabled.PausedDeliveries != 2 || disabled.ResumedDeliveries != 0 {
			t.Fatalf("SetRouteStatus(disabled) = %+v, error = %v", disabled, dErr)
		}
		assertStatuses("paused")

		// A failure after the jobs are inserted must undo the jobs, the deliveries and the status together.
		broken := env.newService(t, &hookInserter{RiverInserter: env.river, after: func(context.Context, pgx.Tx, int) error {
			return errors.New("synthetic enqueue failure")
		}})
		if _, bErr := broken.SetRouteStatus(ctx, tenantA, routeID, routing.StatusActive); bErr == nil {
			t.Fatal("SetRouteStatus(active) succeeded despite enqueue failure")
		}
		assertStatuses("paused")
		if jobs := env.enqueuedDeliveries(ctx, t, routeID); len(jobs) != 0 {
			t.Errorf("rolled back resume left jobs %v", jobs)
		}
		if got, rErr := svc.GetRoute(ctx, tenantA, routeID); rErr != nil || got.Status != routing.StatusDisabled {
			t.Errorf("route after rolled back resume = %+v, error = %v", got, rErr)
		}

		active, aErr := svc.SetRouteStatus(ctx, tenantA, routeID, routing.StatusActive)
		if aErr != nil || active.Route.Status != routing.StatusActive || active.ResumedDeliveries != 2 || active.PausedDeliveries != 0 {
			t.Fatalf("SetRouteStatus(active) = %+v, error = %v", active, aErr)
		}
		assertStatuses("pending")
		var want []string
		for id, status := range before {
			if status == "pending" || status == "snoozed" {
				want = append(want, id.String())
			}
		}
		jobs := env.enqueuedDeliveries(ctx, t, routeID)
		slices.Sort(want)
		slices.Sort(jobs)
		if !slices.Equal(jobs, want) {
			t.Errorf("enqueued deliveries = %v, want %v", jobs, want)
		}

		paused, pErr := svc.SetRouteStatus(ctx, tenantA, routeID, routing.StatusPaused)
		if pErr != nil || paused.PausedDeliveries != 2 {
			t.Errorf("SetRouteStatus(paused) = %+v, error = %v", paused, pErr)
		}
		if _, sErr := svc.SetRouteStatus(ctx, tenantA, routeID, "archived"); !errors.Is(sErr, routing.ErrInvalidRoute) {
			t.Errorf("SetRouteStatus(archived) error = %v, want ErrInvalidRoute", sErr)
		}
	})

	t.Run("list pagination", func(t *testing.T) {
		want := []uuid.UUID{routeID}
		for i := range 2 {
			extra, cErr := svc.CreateRoute(ctx, tenantA, routing.CreateRouteInput{Name: fmt.Sprintf("extra %d", i), DestinationURL: testDestination})
			if cErr != nil {
				t.Fatalf("CreateRoute() error = %v", cErr)
			}
			want = slices.Insert(want, 0, extra.Route.ID)
		}

		var got []uuid.UUID
		filter := routing.RouteFilter{Limit: 1}
		for range want {
			page, lErr := svc.ListRoutes(ctx, tenantA, filter)
			if lErr != nil {
				t.Fatalf("ListRoutes() error = %v", lErr)
			}
			for i := range page.Data {
				got = append(got, page.Data[i].ID)
			}
			if !page.HasMore {
				if page.NextCursor != "" {
					t.Error("last page has a next cursor")
				}
				break
			}
			cursor, dErr := ledger.DecodeCursor(page.NextCursor)
			if dErr != nil {
				t.Fatalf("DecodeCursor() error = %v", dErr)
			}
			filter.Cursor = &cursor
		}
		if !slices.Equal(got, want) {
			t.Errorf("paginated route IDs = %v, want %v", got, want)
		}

		status := routing.StatusPaused
		page, lErr := svc.ListRoutes(ctx, tenantA, routing.RouteFilter{Status: &status})
		if lErr != nil || len(page.Data) != 1 || page.Data[0].ID != routeID || !page.Data[0].HasSecondarySecret {
			t.Errorf("ListRoutes(paused) = %+v, error = %v", page, lErr)
		}
		if _, limErr := svc.ListRoutes(ctx, tenantA, routing.RouteFilter{Limit: 101}); !errors.Is(limErr, routing.ErrInvalidRoute) {
			t.Errorf("ListRoutes(limit=101) error = %v, want ErrInvalidRoute", limErr)
		}
		if _, curErr := svc.ListRoutes(ctx, tenantA, routing.RouteFilter{Cursor: &routing.Cursor{}}); !errors.Is(curErr, routing.ErrInvalidCursor) {
			t.Errorf("ListRoutes(zero cursor) error = %v, want ErrInvalidCursor", curErr)
		}
	})

	t.Run("tenant isolation", func(t *testing.T) {
		live := db.TenantContext{TenantID: tenantA.TenantID, Environment: db.EnvLive}
		for name, tc := range map[string]db.TenantContext{"tenant B": tenantB, "tenant A live": live} {
			_, getErr := svc.GetRoute(ctx, tc, routeID)
			_, updErr := svc.UpdateRoute(ctx, tc, routeID, routing.UpdateRouteInput{})
			_, setErr := svc.SetRouteStatus(ctx, tc, routeID, routing.StatusActive)
			_, rotErr := svc.RotateRouteSecret(ctx, tc, routeID)
			_, revErr := svc.ListRouteRevisions(ctx, tc, routeID)
			for i, opErr := range []error{getErr, updErr, setErr, rotErr, revErr} {
				if !errors.Is(opErr, routing.ErrRouteNotFound) {
					t.Errorf("%s operation %d error = %v, want ErrRouteNotFound", name, i, opErr)
				}
			}
			page, lErr := svc.ListRoutes(ctx, tc, routing.RouteFilter{})
			if lErr != nil || page.Data == nil || len(page.Data) != 0 {
				t.Errorf("%s ListRoutes() = %+v, error = %v, want empty non-nil page", name, page, lErr)
			}
		}
	})
}

func TestRoutingIntegration_RawRoutesNeedPayloadScope(t *testing.T) {
	env := setupRoutingIntegrationEnv(t)
	ctx := t.Context()
	svc := env.newService(t, env.river)
	canonical, raw := routing.PayloadModeCanonical, routing.PayloadModeRaw
	sameURL, newURL, newName, newAttempts := testDestination, "https://other.example.com/hooks", "renamed", int32(3)

	// assertUnchanged checks that a refused update left the route and its revisions alone.
	assertUnchanged := func(t *testing.T, tc db.TenantContext, want routing.RouteRecord) {
		t.Helper()
		if got, err := svc.GetRoute(ctx, tc, want.ID); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("refused update: route = %+v, error = %v, want %+v", got, err, want)
		}
		if revisions, err := svc.ListRouteRevisions(ctx, tc, want.ID); err != nil || len(revisions) != 1 {
			t.Errorf("refused update: revisions = %+v, error = %v, want 1", revisions, err)
		}
	}

	t.Run("create raw", func(t *testing.T) {
		tc, _ := env.provisionTenant(ctx, t)
		input := routing.CreateRouteInput{Name: "raw", DestinationURL: testDestination, PayloadMode: raw}
		if _, err := svc.CreateRoute(ctx, tc, input); !errors.Is(err, routing.ErrPayloadScopeRequired) {
			t.Errorf("CreateRoute() without the scope error = %v, want ErrPayloadScopeRequired", err)
		}
		if page, err := svc.ListRoutes(ctx, tc, routing.RouteFilter{}); err != nil || len(page.Data) != 0 {
			t.Errorf("refused create: routes = %+v, error = %v, want none", page.Data, err)
		}
		input.AllowRawPayload = true
		if created, err := svc.CreateRoute(ctx, tc, input); err != nil || created.Route.PayloadMode != raw {
			t.Errorf("CreateRoute() with the scope = %+v, error = %v", created, err)
		}
	})

	for _, tt := range []struct {
		name         string
		from         string
		change       routing.UpdateRouteInput
		needsPayload bool
	}{
		{"canonical to raw", canonical, routing.UpdateRouteInput{PayloadMode: &raw}, true},
		{"raw, new destination", raw, routing.UpdateRouteInput{DestinationURL: &newURL}, true},
		{"raw, same destination sent again", raw, routing.UpdateRouteInput{PayloadMode: &raw, DestinationURL: &sameURL}, false},
		{"raw, new max_attempts", raw, routing.UpdateRouteInput{MaxAttempts: &newAttempts}, false},
		{"raw, new name", raw, routing.UpdateRouteInput{Name: &newName}, false},
		{"raw to canonical with a new destination", raw, routing.UpdateRouteInput{PayloadMode: &canonical, DestinationURL: &newURL}, false},
		{"canonical to raw with a new destination", canonical, routing.UpdateRouteInput{PayloadMode: &raw, DestinationURL: &newURL}, true},
	} {
		for _, allow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, scope %t", tt.name, allow), func(t *testing.T) {
				tc, _ := env.provisionTenant(ctx, t)
				created, err := svc.CreateRoute(ctx, tc, routing.CreateRouteInput{
					Name: "route", DestinationURL: testDestination, PayloadMode: tt.from, AllowRawPayload: true,
				})
				if err != nil {
					t.Fatalf("CreateRoute() error = %v", err)
				}

				change := tt.change
				change.AllowRawPayload = allow
				updated, err := svc.UpdateRoute(ctx, tc, created.Route.ID, change)
				if tt.needsPayload && !allow {
					if !errors.Is(err, routing.ErrPayloadScopeRequired) {
						t.Errorf("UpdateRoute() error = %v, want ErrPayloadScopeRequired", err)
					}
					assertUnchanged(t, tc, created.Route)
					return
				}

				want := created.Route
				if change.Name != nil {
					want.Name = *change.Name
				}
				if change.DestinationURL != nil {
					want.DestinationURL = *change.DestinationURL
				}
				if change.PayloadMode != nil {
					want.PayloadMode = *change.PayloadMode
				}
				if change.MaxAttempts != nil {
					want.MaxAttempts = *change.MaxAttempts
				}
				want.CurrentRevision, want.UpdatedAt = 2, updated.UpdatedAt
				if err != nil || !reflect.DeepEqual(updated, want) {
					t.Errorf("UpdateRoute() = %+v, error = %v, want %+v", updated, err, want)
				}
			})
		}
	}

	// The payload mode changes while an update without the scope waits for the route lock.
	for _, tt := range []struct {
		name     string
		from, to string
		change   routing.UpdateRouteInput
	}{
		{"switched to raw while a destination change waits", canonical, raw, routing.UpdateRouteInput{DestinationURL: &newURL}},
		{"switched to canonical while an update that keeps it raw waits", raw, canonical, routing.UpdateRouteInput{PayloadMode: &raw}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc, _ := env.provisionTenant(ctx, t)
			created, err := svc.CreateRoute(ctx, tc, routing.CreateRouteInput{
				Name: "race", DestinationURL: testDestination, PayloadMode: tt.from, AllowRawPayload: true,
			})
			if err != nil {
				t.Fatalf("CreateRoute() error = %v", err)
			}

			updated := make(chan error, 1)
			env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
				if _, updErr := tx.Exec(txCtx, `UPDATE public.routes SET payload_mode = $2 WHERE id = $1`, created.Route.ID, tt.to); updErr != nil {
					return updErr
				}
				go func() {
					_, updErr := svc.UpdateRoute(ctx, tc, created.Route.ID, tt.change)
					updated <- updErr
				}()
				for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
					var waiting bool
					if qErr := tx.QueryRow(txCtx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); qErr != nil {
						return qErr
					}
					if waiting {
						return nil
					}
					if time.Now().After(deadline) {
						return errors.New("the update never waited for the route lock")
					}
				}
			})
			if err := <-updated; !errors.Is(err, routing.ErrPayloadScopeRequired) {
				t.Errorf("UpdateRoute() error = %v, want ErrPayloadScopeRequired", err)
			}
			want := created.Route
			want.PayloadMode = tt.to
			assertUnchanged(t, tc, want)
		})
	}
}

func TestRoutingIntegration_ResumeInBatches(t *testing.T) {
	env := setupRoutingIntegrationEnv(t)
	ctx := t.Context()
	const (
		batchSize = 500 // routing.resumeBatchSize
		total     = 2*batchSize + 1
	)
	errEnqueue := errors.New("synthetic enqueue failure")

	for _, tt := range []struct {
		name        string
		after       func(ctx context.Context, tx pgx.Tx, routeID uuid.UUID, call int) error
		wantErr     error
		wantCalls   int
		wantResumed int
		wantStatus  string
	}{
		{
			name:      "all batches",
			after:     func(context.Context, pgx.Tx, uuid.UUID, int) error { return nil },
			wantCalls: 3, wantResumed: total, wantStatus: routing.StatusActive,
		},
		{
			// Committing the pause with batch 1 gives batch 2 the state a concurrent operator would leave.
			name: "stops when paused between batches",
			after: func(ctx context.Context, tx pgx.Tx, routeID uuid.UUID, _ int) error {
				_, err := sqlcgen.New(tx).UpdateRouteStatus(ctx, sqlcgen.UpdateRouteStatusParams{ID: routeID, Status: routing.StatusPaused})
				return err
			},
			wantCalls: 1, wantResumed: batchSize, wantStatus: routing.StatusPaused,
		},
		{
			name: "later batch fails",
			after: func(_ context.Context, _ pgx.Tx, _ uuid.UUID, call int) error {
				if call == 2 {
					return errEnqueue
				}
				return nil
			},
			wantErr: errEnqueue, wantCalls: 2, wantResumed: batchSize, wantStatus: routing.StatusActive,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tc, sourceID := env.provisionTenant(ctx, t)
			svc := env.newService(t, env.river)
			created, err := svc.CreateRoute(ctx, tc, routing.CreateRouteInput{Name: "backlog", DestinationURL: testDestination})
			if err != nil {
				t.Fatalf("CreateRoute() error = %v", err)
			}
			routeID := created.Route.ID
			args := env.insertRawEvent(ctx, t, tc, sourceID, "24_account_updated.json")
			if nErr := env.normalizer(t, planWithStatus(created.Route, "pending")).NormalizeRawEvent(ctx, args); nErr != nil {
				t.Fatalf("NormalizeRawEvent() error = %v", nErr)
			}
			// One event plans one original delivery per route, so replays of it fill the backlog.
			env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
				_, insErr := tx.Exec(txCtx, `INSERT INTO public.deliveries (
				    id, tenant_id, environment, route_id, route_revision, canonical_event_id, raw_event_id, raw_event_created_at,
				    idempotency_key, max_attempts, parent_delivery_id, replay_batch_id, replay_actor, replay_reason)
				  SELECT gen_random_uuid(), tenant_id, environment, route_id, route_revision, canonical_event_id, raw_event_id, raw_event_created_at,
				    idempotency_key, max_attempts, id, gen_random_uuid(), 'test', 'backlog'
				  FROM public.deliveries, generate_series(2, $2::integer)
				  WHERE route_id = $1`, routeID, total)
				return insErr
			})
			if paused, pErr := svc.SetRouteStatus(ctx, tc, routeID, routing.StatusPaused); pErr != nil || paused.PausedDeliveries != total {
				t.Fatalf("SetRouteStatus(paused) = %+v, error = %v, want %d paused", paused, pErr, total)
			}

			inserter := &hookInserter{RiverInserter: env.river, after: func(ctx context.Context, tx pgx.Tx, call int) error {
				return tt.after(ctx, tx, routeID, call)
			}}
			result, err := env.newService(t, inserter).SetRouteStatus(ctx, tc, routeID, routing.StatusActive)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("SetRouteStatus(active) error = %v, want %v", err, tt.wantErr)
			}
			if err == nil && (result.ResumedDeliveries != tt.wantResumed || result.Route.Status != tt.wantStatus) {
				t.Errorf("SetRouteStatus(active) = %+v, want %d resumed and route %s", result, tt.wantResumed, tt.wantStatus)
			}
			if inserter.calls != tt.wantCalls {
				t.Errorf("InsertManyTx calls = %d, want %d", inserter.calls, tt.wantCalls)
			}
			// assertResumed checks that the pending deliveries are exactly the enqueued ones, once each.
			assertResumed := func(want int) {
				t.Helper()
				var pending []string
				for id, status := range env.deliveryStatuses(ctx, t, tc, routeID) {
					if status == "pending" {
						pending = append(pending, id.String())
					}
				}
				jobs := env.enqueuedDeliveries(ctx, t, routeID)
				slices.Sort(pending)
				slices.Sort(jobs)
				if len(jobs) != want || !slices.Equal(jobs, pending) {
					t.Errorf("enqueued = %d, pending = %d, want the same %d deliveries", len(jobs), len(pending), want)
				}
			}
			assertResumed(tt.wantResumed)
			if got, gErr := svc.GetRoute(ctx, tc, routeID); gErr != nil || got.Status != tt.wantStatus {
				t.Errorf("route = %+v, error = %v, want status %s", got, gErr, tt.wantStatus)
			}

			// Setting active again picks up whatever is still paused.
			again, err := svc.SetRouteStatus(ctx, tc, routeID, routing.StatusActive)
			if err != nil || again.ResumedDeliveries != total-tt.wantResumed || again.Route.Status != routing.StatusActive {
				t.Errorf("second SetRouteStatus(active) = %+v, error = %v, want %d resumed", again, err, total-tt.wantResumed)
			}
			assertResumed(total)
		})
	}
}

func TestRoutingIntegration_NormalizerInvokesDeliveryPlannerTransactionally(t *testing.T) {
	env := setupRoutingIntegrationEnv(t)
	ctx := t.Context()
	tc, sourceID := env.provisionTenant(ctx, t)

	countEvents := func(rawEventID uuid.UUID) (count int) {
		t.Helper()
		env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(txCtx, `SELECT count(*) FROM public.canonical_events WHERE raw_event_id = $1`, rawEventID).Scan(&count)
		})
		return count
	}

	for _, tt := range []struct {
		fixture     string
		eventType   domain.EventType
		wantEntries bool
	}{
		{"04_payment_intent_succeeded.json", domain.EventPaymentSucceeded, true},
		{"24_account_updated.json", domain.EventAccountUpdated, false},
	} {
		t.Run(string(tt.eventType), func(t *testing.T) {
			args := env.insertRawEvent(ctx, t, tc, sourceID, tt.fixture)

			errPlan := errors.New("synthetic planner failure")
			failing := env.normalizer(t, plannerFunc(func(context.Context, pgx.Tx, db.TenantContext, domain.CanonicalEvent, []domain.LedgerEntry) error {
				return errPlan
			}))
			if err := failing.NormalizeRawEvent(ctx, args); !errors.Is(err, errPlan) {
				t.Fatalf("NormalizeRawEvent() error = %v, want planner error", err)
			}
			if got := countEvents(args.RawEventID); got != 0 {
				t.Fatalf("canonical events after planner failure = %d, want 0", got)
			}

			calls := 0
			recording := env.normalizer(t, plannerFunc(func(txCtx context.Context, tx pgx.Tx, gotTC db.TenantContext, event domain.CanonicalEvent, entries []domain.LedgerEntry) error {
				calls++
				row, err := sqlcgen.New(tx).GetCanonicalEventByID(txCtx, event.ID)
				if err != nil {
					return fmt.Errorf("canonical event not visible to planner: %w", err)
				}
				if gotTC != tc || event.EventType != tt.eventType || event.TenantID != tc.TenantID ||
					event.SourceID != sourceID || event.RawEventID != args.RawEventID ||
					!event.RawEventCreatedAt.Equal(args.RawEventCreatedAt) || !event.OccurredAt.Equal(row.OccurredAt) ||
					len(event.Data) == 0 || len(event.Metadata) == 0 {
					t.Errorf("planner event = %+v", event)
				}
				if (len(entries) > 0) != tt.wantEntries {
					t.Errorf("planner entries = %d, want entries %t", len(entries), tt.wantEntries)
				}
				for i := range entries {
					if entries[i].ID == uuid.Nil || entries[i].CanonicalEventID != event.ID {
						t.Errorf("planner entry %d lacks persisted IDs", i)
					}
				}
				return nil
			}))
			// The second run is a River redelivery and must not plan again.
			for range 2 {
				if err := recording.NormalizeRawEvent(ctx, args); err != nil {
					t.Fatalf("NormalizeRawEvent() error = %v", err)
				}
			}
			if calls != 1 || countEvents(args.RawEventID) != 1 {
				t.Errorf("planner calls = %d, canonical events = %d, want 1 and 1", calls, countEvents(args.RawEventID))
			}
		})
	}

	t.Run("sibling event for one payment", func(t *testing.T) {
		siblingTC, siblingSource := env.provisionTenant(ctx, t)
		var got []domain.LedgerEntry
		var gotEvent domain.CanonicalEvent
		recording := env.normalizer(t, plannerFunc(func(_ context.Context, _ pgx.Tx, _ db.TenantContext, event domain.CanonicalEvent, entries []domain.LedgerEntry) error {
			gotEvent, got = event, slices.Clone(entries)
			return nil
		}))
		plan := func(args queue.NormalizeRawEventArgs) domain.LedgerEntry {
			t.Helper()
			got, gotEvent = nil, domain.CanonicalEvent{}
			if err := recording.NormalizeRawEvent(ctx, args); err != nil {
				t.Fatalf("NormalizeRawEvent() error = %v", err)
			}
			if gotEvent.RawEventID != args.RawEventID || len(got) != 1 {
				t.Fatalf("planner event = %+v, entries = %+v, want this event with 1 entry", gotEvent, got)
			}
			return got[0]
		}

		first := plan(env.insertRawEvent(ctx, t, siblingTC, siblingSource, "04_payment_intent_succeeded.json"))
		if first.ID == uuid.Nil || first.CanonicalEventID != gotEvent.ID {
			t.Errorf("payment_intent.succeeded entry = %+v, want persisted IDs", first)
		}

		// The charge behind the fixture's payment intent reports the same settlement.
		sibling := plan(env.insertRawPayload(ctx, t, siblingTC, siblingSource, []byte(`{
			"id": "evt_syn_ch_succeeded_sibling", "object": "event", "api_version": "2025-02-24.acacia",
			"created": 1735689631, "livemode": false, "type": "charge.succeeded",
			"data": {"object": {
				"id": "ch_syn_001", "object": "charge", "payment_intent": "pi_syn_001", "amount": 5000,
				"amount_captured": 5000, "amount_refunded": 0, "currency": "usd", "paid": true, "captured": true,
				"status": "succeeded", "created": 1735689631
			}}
		}`)))
		if sibling.ID != uuid.Nil || sibling.CanonicalEventID != uuid.Nil {
			t.Errorf("charge.succeeded entry = %+v, want nil IDs on the deduplicated entry", sibling)
		}
		if sibling.MovementKey != first.MovementKey || sibling.EntryType != domain.EntrySettlement ||
			sibling.AmountMinor != 5000 || sibling.Currency != domain.CurrencyUSD {
			t.Errorf("charge.succeeded entry = %+v, want the settlement of %+v", sibling, first)
		}
	})
}
