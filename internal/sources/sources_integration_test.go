package sources_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/sources"
)

const testSecret = "synthetic-source-secret"

// futureAdapter stands for a provider that this package knows nothing about.
type futureAdapter struct{ adapter.ProviderAdapter }

func (futureAdapter) Provider() string                     { return "future" }
func (futureAdapter) ValidateConfig(json.RawMessage) error { return nil }

type sourcesTestEnv struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	keyring  *crypto.Keyring
	river    *river.Client[pgx.Tx]
	svc      *sources.PostgresService
}

func setupSourcesIntegrationEnv(t *testing.T) sourcesTestEnv {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres sources integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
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

	keyring, err := crypto.NewSingleKeyring(3, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatalf("NewSingleKeyring() error = %v", err)
	}
	registry, err := ingest.NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}
	if regErr := registry.Register(futureAdapter{}); regErr != nil {
		t.Fatalf("Register() error = %v", regErr)
	}
	riverClient, err := queue.NewInsertOnlyClient(appPool, queue.Config{Schema: db.DefaultRiverSchema})
	if err != nil {
		t.Fatalf("NewInsertOnlyClient() error = %v", err)
	}
	svc, err := sources.NewPostgresService(appPool, keyring, registry, db.DefaultRiverSchema)
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}
	return sourcesTestEnv{migrator: migratorPool, app: appPool, keyring: keyring, river: riverClient, svc: svc}
}

func (env sourcesTestEnv) createTenant(ctx context.Context, t *testing.T) db.TenantContext {
	t.Helper()
	tenant, err := access.CreateTenant(ctx, env.migrator, "src-"+uuid.Must(uuid.NewV7()).String()[24:], "Sources tenant")
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	return db.TenantContext{TenantID: tenant.ID, Environment: db.EnvSandbox}
}

func (env sourcesTestEnv) createSource(ctx context.Context, t *testing.T, tc db.TenantContext, name, provider, cfg string) sources.SourceRecord {
	t.Helper()
	source, err := env.svc.CreateSource(ctx, tc, sources.CreateSourceInput{
		Name: name, Provider: provider, Config: json.RawMessage(cfg), SigningSecret: testSecret,
	})
	if err != nil {
		t.Fatalf("CreateSource(%s) error = %v", name, err)
	}
	return source
}

func (env sourcesTestEnv) inTenantTx(ctx context.Context, t *testing.T, tc db.TenantContext, fn func(ctx context.Context, tx pgx.Tx) error) {
	t.Helper()
	if err := db.WithTenantTx(ctx, env.app, tc, fn); err != nil {
		t.Fatalf("tenant tx error = %v", err)
	}
}

// storedSecrets decrypts a source's secrets as intake does. It returns "" for a missing secondary.
func (env sourcesTestEnv) storedSecrets(ctx context.Context, t *testing.T, tc db.TenantContext, id uuid.UUID) (primary, secondary string) {
	t.Helper()
	stored, err := db.ResolveSourceContext(ctx, env.app, id)
	if err != nil {
		t.Fatalf("ResolveSourceContext() error = %v", err)
	}
	decrypt := func(ciphertext []byte, version int32) string {
		plaintext, decErr := env.keyring.Decrypt(version, ciphertext, crypto.SourceSecretAAD(tc.TenantID, string(tc.Environment), id, version))
		if decErr != nil {
			t.Fatalf("Decrypt() error = %v", decErr)
		}
		return string(plaintext)
	}
	primary = decrypt(stored.SigningSecretCiphertext, stored.KeyVersion)
	if stored.SecondaryKeyVersion != nil {
		secondary = decrypt(stored.SecondarySecretCiphertext, *stored.SecondaryKeyVersion)
	}
	return primary, secondary
}

// awaitBlocked returns once another session waits for a lock that tx holds.
func awaitBlocked(ctx context.Context, tx pgx.Tx) error {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var waiting bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil || waiting {
			return err
		}
	}
	return errors.New("no session ever waited for the lock")
}

func ptr[T any](v T) *T { return &v }

func configPatch(cfg string) sources.UpdateSourceInput {
	return sources.UpdateSourceInput{Config: ptr(json.RawMessage(cfg))}
}

func TestSourcesIntegration_LifecycleAndRotation(t *testing.T) {
	env := setupSourcesIntegrationEnv(t)
	ctx := t.Context()
	tc := env.createTenant(ctx, t)

	created := env.createSource(ctx, t, tc, "  Billing  ", "stripe", "")
	id := created.ID
	want := sources.SourceRecord{
		ID: id, TenantID: tc.TenantID, Environment: "sandbox", Name: "Billing", Provider: "stripe", Status: "active",
		Config: ledger.JSONObject(`{}`), ReplayWindowSeconds: 300, KeyVersion: 3, IngestPath: "/v1/ingest/" + id.String(),
		CreatedAt: created.CreatedAt, UpdatedAt: created.CreatedAt,
	}
	if created.CreatedAt.IsZero() || !reflect.DeepEqual(created, want) {
		t.Fatalf("CreateSource() = %+v, want %+v", created, want)
	}
	if primary, secondary := env.storedSecrets(ctx, t, tc, id); primary != testSecret || secondary != "" {
		t.Errorf("a new source's stored secrets are not the submitted one alone")
	}

	const (
		badHMAC = `{"signature_algorithm":"md5"}`
		// Valid as sent, because Go reads the last mapping. PostgreSQL stores the two in the other order.
		badOnceStored = `{"mapping":{"event_type":"bad"},"Mapping":{"event_type":"$.type"}}`
		ownWindow     = `{"replay_window_seconds":60}`
	)
	for name, input := range map[string]sources.CreateSourceInput{
		"unknown provider":       {Name: "x", Provider: "nope", SigningSecret: testSecret},
		"unknown Stripe field":   {Name: "x", Provider: "stripe", Config: json.RawMessage(`{"extra":1}`), SigningSecret: testSecret},
		"bad custom HMAC config": {Name: "x", Provider: "custom_hmac", Config: json.RawMessage(badHMAC), SigningSecret: testSecret},
		"config bad once stored": {Name: "x", Provider: "custom_hmac", Config: json.RawMessage(badOnceStored), SigningSecret: testSecret},
		"config not an object":   {Name: "x", Provider: "custom_hmac", Config: json.RawMessage(`null`), SigningSecret: testSecret},
		"window in the config":   {Name: "x", Provider: "custom_hmac", Config: json.RawMessage(ownWindow), SigningSecret: testSecret},
		"negative window":        {Name: "x", Provider: "stripe", ReplayWindowSeconds: -1, SigningSecret: testSecret},
		"window over a day":      {Name: "x", Provider: "stripe", ReplayWindowSeconds: 86401, SigningSecret: testSecret},
		"blank name":             {Name: " ", Provider: "stripe", SigningSecret: testSecret},
		"secret with a newline":  {Name: "x", Provider: "stripe", SigningSecret: testSecret + "\n"},
	} {
		if _, err := env.svc.CreateSource(ctx, tc, input); !errors.Is(err, sources.ErrInvalidSource) || strings.Contains(err.Error(), testSecret) {
			t.Errorf("CreateSource() with %s error = %v, want ErrInvalidSource without the secret", name, err)
		}
	}
	for name, input := range map[string]sources.UpdateSourceInput{
		"unknown Stripe field": configPatch(`{"extra":1}`),
		"zero window":          {ReplayWindowSeconds: ptr[int32](0)},
		"negative window":      {ReplayWindowSeconds: ptr[int32](-1)},
		"window over a day":    {ReplayWindowSeconds: ptr[int32](86401)},
		"blank name":           {Name: ptr(" ")},
	} {
		if _, err := env.svc.UpdateSource(ctx, tc, id, input); !errors.Is(err, sources.ErrInvalidSource) {
			t.Errorf("UpdateSource() with %s error = %v, want ErrInvalidSource", name, err)
		}
	}
	if _, err := env.svc.SetSourceStatus(ctx, tc, id, "deleted"); !errors.Is(err, sources.ErrInvalidSource) {
		t.Errorf("SetSourceStatus(deleted) error = %v, want ErrInvalidSource", err)
	}
	if _, err := env.svc.RotateSourceSecret(ctx, tc, id, " "+testSecret); !errors.Is(err, sources.ErrInvalidSource) || strings.Contains(err.Error(), testSecret) {
		t.Errorf("RotateSourceSecret() with a leading space error = %v, want ErrInvalidSource without the secret", err)
	}
	if page, err := env.svc.ListSources(ctx, tc, sources.SourceFilter{}); err != nil || !reflect.DeepEqual(page.Data, []sources.SourceRecord{created}) {
		t.Fatalf("sources after refused changes = %+v, error = %v, want only the unchanged source", page, err)
	}

	hmac := env.createSource(ctx, t, tc, "HMAC", "custom_hmac", "")
	for name, cfg := range map[string]string{"bad custom HMAC config": badHMAC, "config bad once stored": badOnceStored, "window in the config": ownWindow} {
		if _, err := env.svc.UpdateSource(ctx, tc, hmac.ID, configPatch(cfg)); !errors.Is(err, sources.ErrInvalidSource) {
			t.Errorf("UpdateSource() with %s error = %v, want ErrInvalidSource", name, err)
		}
	}
	if got, err := env.svc.GetSource(ctx, tc, hmac.ID); err != nil || !reflect.DeepEqual(got, hmac) {
		t.Errorf("source after refused configs = %+v, error = %v, want %+v", got, err, hmac)
	}

	// A window stored in a config before it was refused there does not get in the way of other changes.
	env.inTenantTx(ctx, t, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.sources SET config = $1::text::jsonb WHERE id = $2`, ownWindow, hmac.ID)
		return err
	})
	if got, err := env.svc.UpdateSource(ctx, tc, hmac.ID, sources.UpdateSourceInput{Name: ptr("HMAC EU")}); err != nil || got.Name != "HMAC EU" || !strings.Contains(string(got.Config), "replay_window_seconds") {
		t.Errorf("rename with a window in the stored config = %+v, error = %v, want it renamed and the config kept", got, err)
	}
	if _, err := env.svc.UpdateSource(ctx, tc, hmac.ID, configPatch(ownWindow)); !errors.Is(err, sources.ErrInvalidSource) || !strings.Contains(err.Error(), "the source's own replay_window_seconds") {
		t.Errorf("UpdateSource() with the stored window error = %v, want ErrInvalidSource naming the source's setting", err)
	}
	if got, err := env.svc.UpdateSource(ctx, tc, hmac.ID, configPatch(`{}`)); err != nil || string(got.Config) != `{}` {
		t.Errorf("removal of the stored window = %+v, error = %v", got, err)
	}

	// changed checks a successful change: it returns what is stored, and intake sees a new updated_at.
	last := created
	changed := func(step string) func(sources.SourceRecord, error) {
		return func(got sources.SourceRecord, err error) {
			t.Helper()
			if err != nil || !got.UpdatedAt.After(last.UpdatedAt) {
				t.Fatalf("%s = %+v, error = %v, want updated_at after %s", step, got, err, last.UpdatedAt)
			}
			if stored, getErr := env.svc.GetSource(ctx, tc, id); getErr != nil || !reflect.DeepEqual(stored, got) {
				t.Fatalf("GetSource() after %s = %+v, error = %v, want %+v", step, stored, getErr, got)
			}
			last = got
		}
	}

	changed("update")(env.svc.UpdateSource(ctx, tc, id, sources.UpdateSourceInput{
		Name: ptr(" Payments "), Config: ptr(json.RawMessage(" ")), ReplayWindowSeconds: ptr[int32](86400),
	}))
	if last.Name != "Payments" || last.ReplayWindowSeconds != 86400 || string(last.Config) != `{}` {
		t.Errorf("UpdateSource() = %+v", last)
	}
	changed("update of the window")(env.svc.UpdateSource(ctx, tc, id, sources.UpdateSourceInput{ReplayWindowSeconds: ptr[int32](1)}))
	if last.Name != "Payments" || last.ReplayWindowSeconds != 1 {
		t.Errorf("UpdateSource() of the window = %+v, want the name kept", last)
	}
	for _, status := range []string{"paused", "disabled", "active"} {
		changed(status)(env.svc.SetSourceStatus(ctx, tc, id, status))
		if last.Status != status {
			t.Errorf("SetSourceStatus(%s) = %+v", status, last)
		}
	}

	changed("rotate")(env.svc.RotateSourceSecret(ctx, tc, id, "synthetic-second-secret"))
	if !last.HasSecondarySecret || last.SecretRotatedAt == nil {
		t.Errorf("RotateSourceSecret() = %+v, want a secondary secret and its time", last)
	}
	rotated, err := db.ResolveSourceContext(ctx, env.app, id)
	if err != nil {
		t.Fatalf("ResolveSourceContext() error = %v", err)
	}
	if _, rotErr := env.svc.RotateSourceSecret(ctx, tc, id, "synthetic-third-secret"); !errors.Is(rotErr, sources.ErrRotationInProgress) {
		t.Errorf("second RotateSourceSecret() error = %v, want ErrRotationInProgress", rotErr)
	}
	if after, resErr := db.ResolveSourceContext(ctx, env.app, id); resErr != nil || !reflect.DeepEqual(after, rotated) {
		t.Errorf("a refused rotation changed the stored source, error = %v", resErr)
	}
	if primary, secondary := env.storedSecrets(ctx, t, tc, id); primary != "synthetic-second-secret" || secondary != testSecret {
		t.Error("after a rotation, the new secret must be primary and the old one secondary")
	}

	changed("finish")(env.svc.FinishSourceRotation(ctx, tc, id))
	if primary, secondary := env.storedSecrets(ctx, t, tc, id); last.HasSecondarySecret || primary != "synthetic-second-secret" || secondary != "" {
		t.Errorf("FinishSourceRotation() = %+v, want only the new secret", last)
	}
	if again, finErr := env.svc.FinishSourceRotation(ctx, tc, id); finErr != nil || !reflect.DeepEqual(again, last) {
		t.Errorf("second FinishSourceRotation() = %+v, error = %v, want %+v", again, finErr, last)
	}
	changed("rotate again")(env.svc.RotateSourceSecret(ctx, tc, id, "synthetic-third-secret"))

	for name, scope := range map[string]db.TenantContext{
		"another tenant":      env.createTenant(ctx, t),
		"another environment": {TenantID: tc.TenantID, Environment: db.EnvLive},
	} {
		for method, call := range map[string]func() (sources.SourceRecord, error){
			"GetSource":    func() (sources.SourceRecord, error) { return env.svc.GetSource(ctx, scope, id) },
			"UpdateSource": func() (sources.SourceRecord, error) { return env.svc.UpdateSource(ctx, scope, id, configPatch(`{}`)) },
			"UpdateSource with a name": func() (sources.SourceRecord, error) {
				return env.svc.UpdateSource(ctx, scope, id, sources.UpdateSourceInput{Name: ptr("Taken over")})
			},
			"SetSourceStatus":      func() (sources.SourceRecord, error) { return env.svc.SetSourceStatus(ctx, scope, id, "disabled") },
			"RotateSourceSecret":   func() (sources.SourceRecord, error) { return env.svc.RotateSourceSecret(ctx, scope, id, testSecret) },
			"FinishSourceRotation": func() (sources.SourceRecord, error) { return env.svc.FinishSourceRotation(ctx, scope, id) },
		} {
			if got, callErr := call(); !errors.Is(callErr, sources.ErrSourceNotFound) || !reflect.DeepEqual(got, sources.SourceRecord{}) {
				t.Errorf("%s() from %s = %+v, error = %v, want ErrSourceNotFound", method, name, got, callErr)
			}
		}
		if page, listErr := env.svc.ListSources(ctx, scope, sources.SourceFilter{}); listErr != nil || page.Data == nil || len(page.Data) != 0 {
			t.Errorf("ListSources() from %s = %+v, error = %v, want an empty non-nil page", name, page, listErr)
		}
	}
	if got, getErr := env.svc.GetSource(ctx, tc, id); getErr != nil || !reflect.DeepEqual(got, last) {
		t.Errorf("source after foreign calls = %+v, error = %v, want %+v", got, getErr, last)
	}
}

func TestSourcesIntegration_List(t *testing.T) {
	env := setupSourcesIntegrationEnv(t)
	ctx := t.Context()
	tc := env.createTenant(ctx, t)

	first := env.createSource(ctx, t, tc, "Billing", "stripe", "")
	second := env.createSource(ctx, t, tc, "Billing EU", "custom_hmac", `{"mapping":{"external_event_id":"$.uid"}}`)
	third := env.createSource(ctx, t, tc, "Payouts", "stripe", "")
	second, err := env.svc.SetSourceStatus(ctx, tc, second.ID, "paused")
	if err != nil {
		t.Fatalf("SetSourceStatus() error = %v", err)
	}

	page, err := env.svc.ListSources(ctx, tc, sources.SourceFilter{Limit: 2})
	if err != nil || !page.HasMore || !reflect.DeepEqual(page.Data, []sources.SourceRecord{third, second}) {
		t.Fatalf("first page = %+v, error = %v, want the two newest and more", page, err)
	}
	cursor, err := ledger.DecodeCursor(page.NextCursor)
	if err != nil {
		t.Fatalf("DecodeCursor() error = %v", err)
	}
	page, err = env.svc.ListSources(ctx, tc, sources.SourceFilter{Limit: 2, Cursor: &cursor})
	if err != nil || page.HasMore || page.NextCursor != "" || !reflect.DeepEqual(page.Data, []sources.SourceRecord{first}) {
		t.Fatalf("last page = %+v, error = %v, want only the oldest", page, err)
	}

	for name, tt := range map[string]struct {
		filter sources.SourceFilter
		want   []sources.SourceRecord
	}{
		"name":            {sources.SourceFilter{Name: ptr("Billing")}, []sources.SourceRecord{first}},
		"other case":      {sources.SourceFilter{Name: ptr("billing")}, []sources.SourceRecord{}},
		"status":          {sources.SourceFilter{Status: ptr("paused")}, []sources.SourceRecord{second}},
		"name and status": {sources.SourceFilter{Name: ptr("Billing"), Status: ptr("paused")}, []sources.SourceRecord{}},
	} {
		if got, listErr := env.svc.ListSources(ctx, tc, tt.filter); listErr != nil || !reflect.DeepEqual(got.Data, tt.want) {
			t.Errorf("ListSources() by %s = %+v, error = %v, want %+v", name, got.Data, listErr, tt.want)
		}
	}
	for name, tt := range map[string]struct {
		filter sources.SourceFilter
		want   error
	}{
		"negative limit":      {sources.SourceFilter{Limit: -1}, sources.ErrInvalidSource},
		"unknown status":      {sources.SourceFilter{Status: ptr("deleted")}, sources.ErrInvalidSource},
		"NUL in the name":     {sources.SourceFilter{Name: ptr("a\x00")}, sources.ErrInvalidSource},
		"cursor without data": {sources.SourceFilter{Cursor: &ledger.Cursor{}}, ledger.ErrInvalidCursor},
	} {
		if _, listErr := env.svc.ListSources(ctx, tc, tt.filter); !errors.Is(listErr, tt.want) {
			t.Errorf("ListSources() with %s error = %v, want %v", name, listErr, tt.want)
		}
	}
}

func TestSourcesIntegration_NamesAreUnique(t *testing.T) {
	env := setupSourcesIntegrationEnv(t)
	ctx := t.Context()
	tc := env.createTenant(ctx, t)

	const creates = 8
	results := make(chan error, creates)
	for range creates {
		go func() {
			_, err := env.svc.CreateSource(ctx, tc, sources.CreateSourceInput{Name: "Billing", Provider: "stripe", SigningSecret: testSecret})
			results <- err
		}()
	}
	succeeded := 0
	for range creates {
		if err := <-results; err == nil {
			succeeded++
		} else if !errors.Is(err, sources.ErrNameTaken) {
			t.Errorf("concurrent CreateSource() error = %v, want ErrNameTaken", err)
		}
	}
	page, err := env.svc.ListSources(ctx, tc, sources.SourceFilter{})
	if err != nil || succeeded != 1 || len(page.Data) != 1 {
		t.Fatalf("%d of %d creates succeeded and stored %d sources, error = %v, want 1", succeeded, creates, len(page.Data), err)
	}
	billing := page.Data[0]

	other := env.createSource(ctx, t, tc, "Payouts", "stripe", "")
	if _, err = env.svc.UpdateSource(ctx, tc, other.ID, sources.UpdateSourceInput{Name: ptr(" Billing ")}); !errors.Is(err, sources.ErrNameTaken) {
		t.Errorf("rename to a taken name error = %v, want ErrNameTaken", err)
	}
	if got, renameErr := env.svc.UpdateSource(ctx, tc, other.ID, sources.UpdateSourceInput{Name: ptr("Payouts")}); renameErr != nil || got.Name != "Payouts" {
		t.Errorf("rename to its own name = %+v, error = %v", got, renameErr)
	}

	// A rename waits for a concurrent one and then sees its name.
	renamed := make(chan error, 1)
	env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if lockErr := q.LockSourceNames(txCtx, sqlcgen.LockSourceNamesParams{TenantID: tc.TenantID.String(), Environment: "sandbox"}); lockErr != nil {
			return lockErr
		}
		if _, updErr := q.UpdateSourceSettings(txCtx, sqlcgen.UpdateSourceSettingsParams{
			ID: other.ID, Name: "Refunds", Config: json.RawMessage(`{}`), ReplayWindowSeconds: 300,
		}); updErr != nil {
			return updErr
		}
		go func() {
			_, renameErr := env.svc.UpdateSource(ctx, tc, billing.ID, sources.UpdateSourceInput{Name: ptr("Refunds")})
			renamed <- renameErr
		}()
		return awaitBlocked(txCtx, tx)
	})
	if err = <-renamed; !errors.Is(err, sources.ErrNameTaken) {
		t.Errorf("rename during a rename to the same name error = %v, want ErrNameTaken", err)
	}

	env.createSource(ctx, t, db.TenantContext{TenantID: tc.TenantID, Environment: db.EnvLive}, "Billing", "stripe", "")
	env.createSource(ctx, t, env.createTenant(ctx, t), "Billing", "stripe", "")

	if _, err = env.svc.SetSourceStatus(ctx, tc, billing.ID, "disabled"); err != nil {
		t.Fatalf("SetSourceStatus() error = %v", err)
	}
	if _, err = env.svc.CreateSource(ctx, tc, sources.CreateSourceInput{Name: "Billing", Provider: "stripe", SigningSecret: testSecret}); !errors.Is(err, sources.ErrNameTaken) {
		t.Errorf("CreateSource() with a disabled source's name error = %v, want ErrNameTaken", err)
	}
}

// The configs below read the event ID and type from $.event. Only the named part differs from mapped.
const (
	mapped          = `{"mapping":{"external_event_id":"$.event.uid","event_type":"$.event.kind"}}`
	otherID         = `{"mapping":{"external_event_id":"$.event.ref","event_type":"$.event.kind"}}`
	otherType       = `{"mapping":{"external_event_id":"$.event.uid","event_type":"$.event.name"}}`
	unmappedType    = `{"mapping":{"external_event_id":"$.event.uid"}}`
	explicitType    = `{"mapping":{"external_event_id":"$.event.uid","event_type":"$.type"}}`
	otherObject     = `{"mapping":{"external_event_id":"$.event.uid","event_type":"$.event.kind","external_object_id":"$.object.id"}}`
	otherIDRepeated = `{"mapping":{"external_event_id":"$.event.ref","event_type":"$.event.kind"},"Mapping":{"external_event_id":"$.event.uid","event_type":"$.event.kind"}}`
)

func normalizeJob(tc db.TenantContext, sourceID uuid.UUID) queue.NormalizeRawEventArgs {
	return queue.NormalizeRawEventArgs{
		TenantID: tc.TenantID, Environment: string(tc.Environment), SourceID: sourceID,
		RawEventID: uuid.Must(uuid.NewV7()), RawEventCreatedAt: time.Now().UTC(), Provider: "synthetic",
	}
}

func TestSourcesIntegration_EventIdentityChange(t *testing.T) {
	env := setupSourcesIntegrationEnv(t)
	ctx := t.Context()
	tc := env.createTenant(ctx, t)

	source := env.createSource(ctx, t, tc, "Billing", "custom_hmac", mapped)
	intake, err := ingest.NewPostgresService(env.app, env.river, env.keyring, ingest.SourceCacheOptions{})
	if err != nil {
		t.Fatalf("NewPostgresService() error = %v", err)
	}
	body := []byte(`{"event":{"uid":"evt_017","ref":"ref_017","kind":"payment.succeeded"}}`)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	headers := http.Header{}
	headers.Set("X-Webhook-Timestamp", timestamp)
	headers.Set("X-Webhook-Signature", ingest.ComputeCustomHMACSignature([]byte(testSecret), timestamp, body))
	if accepted, ingestErr := intake.Ingest(ctx, source.ID, headers, body); ingestErr != nil || accepted.ExternalEventID != "evt_017" {
		t.Fatalf("Ingest() = %+v, error = %v, want evt_017 accepted", accepted, ingestErr)
	}

	setJobState := func(state string) {
		t.Helper()
		tag, execErr := env.app.Exec(ctx, `UPDATE river.river_job
			SET state = $1::text::river.river_job_state,
			    finalized_at = CASE WHEN $1::text IN ('completed', 'cancelled', 'discarded') THEN now() END
			WHERE args->>'source_id' = $2`, state, source.ID.String())
		if execErr != nil || tag.RowsAffected() != 1 {
			t.Fatalf("set job state %s: %d jobs, error = %v", state, tag.RowsAffected(), execErr)
		}
	}
	refused := func(name string, input sources.UpdateSourceInput) {
		t.Helper()
		if _, updErr := env.svc.UpdateSource(ctx, tc, source.ID, input); !errors.Is(updErr, sources.ErrReceiptsQueued) {
			t.Errorf("%s error = %v, want ErrReceiptsQueued", name, updErr)
		}
		if got, getErr := env.svc.GetSource(ctx, tc, source.ID); getErr != nil || !reflect.DeepEqual(got, source) {
			t.Errorf("source after a refused %s = %+v, error = %v, want %+v", name, got, getErr, source)
		}
	}
	allowed := func(name string, input sources.UpdateSourceInput) {
		t.Helper()
		got, updErr := env.svc.UpdateSource(ctx, tc, source.ID, input)
		if updErr != nil {
			t.Fatalf("%s error = %v, want it allowed", name, updErr)
		}
		source = got
	}

	for _, state := range []string{"available", "retryable", "running", "scheduled", "pending"} {
		setJobState(state)
		refused(state+": event ID change", configPatch(otherID))
		refused(state+": event type change", configPatch(otherType))
	}

	setJobState("available")
	refused("event type back to its default", configPatch(unmappedType))
	refused("event ID change with a rename", sources.UpdateSourceInput{Name: ptr("New name"), Config: ptr(json.RawMessage(otherID))})
	refused("event ID change hidden by a repeated key", configPatch(otherIDRepeated))
	allowed("another mapping field", configPatch(otherObject))
	allowed("rename", sources.UpdateSourceInput{Name: ptr("Billing EU")})
	allowed("replay window", sources.UpdateSourceInput{ReplayWindowSeconds: ptr[int32](600)})

	idle := env.createSource(ctx, t, tc, "Idle", "custom_hmac", mapped)
	if _, err = env.svc.UpdateSource(ctx, tc, idle.ID, configPatch(otherID)); err != nil {
		t.Errorf("event ID change while only another source has a queued job error = %v", err)
	}

	for i, state := range []string{"completed", "cancelled", "discarded"} {
		setJobState(state)
		allowed(state+": event ID change", configPatch([]string{otherID, mapped}[i%2]))
	}

	// Without a mapping, a body with "Type" and no "type" is rejected. With an explicit $.type it was accepted.
	allowed("explicit $.type", configPatch(explicitType))
	setJobState("available")
	refused("removal of an explicit $.type", configPatch(unmappedType))

	// A stored config that an adapter no longer accepts could have read events in any way.
	env.inTenantTx(ctx, t, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, execErr := tx.Exec(ctx, `UPDATE public.sources SET config = '{"retired_field":1}' WHERE id = $1`, source.ID)
		return execErr
	})
	source.Config = ledger.JSONObject(`{"retired_field": 1}`)
	refused("change of a config that no longer parses", configPatch(mapped))
	allowed("rename with a config that no longer parses", sources.UpdateSourceInput{Name: ptr("Billing")})
}

func TestSourcesIntegration_UnknownProviderIdentityIsTheWholeConfig(t *testing.T) {
	env := setupSourcesIntegrationEnv(t)
	ctx := t.Context()
	tc := env.createTenant(ctx, t)

	source := env.createSource(ctx, t, tc, "Future", "future", `{"a":1,"b":{"c":"d"}}`)
	env.inTenantTx(ctx, t, tc, func(ctx context.Context, tx pgx.Tx) error {
		_, err := env.river.InsertTx(ctx, tx, normalizeJob(tc, source.ID), nil)
		return err
	})
	if _, err := env.svc.UpdateSource(ctx, tc, source.ID, configPatch(`{ "b": {"c":"\u0064"}, "a": 1 }`)); err != nil {
		t.Errorf("the same config written differently error = %v, want it allowed", err)
	}
	if _, err := env.svc.UpdateSource(ctx, tc, source.ID, configPatch(`{"a":1,"b":{"c":"e"}}`)); !errors.Is(err, sources.ErrReceiptsQueued) {
		t.Errorf("a changed config error = %v, want ErrReceiptsQueued", err)
	}
}

func TestSourcesIntegration_SourceLock(t *testing.T) {
	env := setupSourcesIntegrationEnv(t)
	ctx := t.Context()
	tc := env.createTenant(ctx, t)

	t.Run("an identity change waits for intake", func(t *testing.T) {
		source := env.createSource(ctx, t, tc, "Waits", "custom_hmac", mapped)
		updated := make(chan error, 1)
		env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
			if _, err := sqlcgen.New(tx).CheckSourceForIngest(txCtx, source.ID); err != nil {
				return err
			}
			go func() {
				_, err := env.svc.UpdateSource(ctx, tc, source.ID, configPatch(otherID))
				updated <- err
			}()
			if err := awaitBlocked(txCtx, tx); err != nil {
				return err
			}
			_, err := env.river.InsertTx(txCtx, tx, normalizeJob(tc, source.ID), nil)
			return err
		})
		if err := <-updated; !errors.Is(err, sources.ErrReceiptsQueued) {
			t.Errorf("UpdateSource() error = %v, want ErrReceiptsQueued", err)
		}
	})

	t.Run("a rotation waits for another and keeps its secrets", func(t *testing.T) {
		source := env.createSource(ctx, t, tc, "Rotates", "stripe", "")
		rotated := make(chan error, 1)
		env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
			if _, err := sqlcgen.New(tx).RotateSourceSecrets(txCtx, sqlcgen.RotateSourceSecretsParams{
				ID: source.ID, SigningSecretCiphertext: []byte("synthetic-ciphertext"), KeyVersion: 3,
			}); err != nil {
				return err
			}
			go func() {
				_, err := env.svc.RotateSourceSecret(ctx, tc, source.ID, "synthetic-third-secret")
				rotated <- err
			}()
			return awaitBlocked(txCtx, tx)
		})
		if err := <-rotated; !errors.Is(err, sources.ErrRotationInProgress) {
			t.Errorf("RotateSourceSecret() error = %v, want ErrRotationInProgress", err)
		}
	})

	t.Run("a change that waited still advances updated_at", func(t *testing.T) {
		source := env.createSource(ctx, t, tc, "Advances", "stripe", "")
		type result struct {
			source sources.SourceRecord
			err    error
		}
		for _, step := range []struct {
			name string
			call func() (sources.SourceRecord, error)
		}{
			{"update", func() (sources.SourceRecord, error) {
				return env.svc.UpdateSource(ctx, tc, source.ID, sources.UpdateSourceInput{ReplayWindowSeconds: ptr[int32](60)})
			}},
			{"status", func() (sources.SourceRecord, error) { return env.svc.SetSourceStatus(ctx, tc, source.ID, "paused") }},
			{"rotate", func() (sources.SourceRecord, error) {
				return env.svc.RotateSourceSecret(ctx, tc, source.ID, "synthetic-second-secret")
			}},
			{"finish", func() (sources.SourceRecord, error) { return env.svc.FinishSourceRotation(ctx, tc, source.ID) }},
		} {
			changed := make(chan result, 1)
			var committed time.Time
			env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
				if _, err := sqlcgen.New(tx).GetSourceByIDForUpdate(txCtx, source.ID); err != nil {
					return err
				}
				go func() {
					got, err := step.call()
					changed <- result{got, err}
				}()
				if err := awaitBlocked(txCtx, tx); err != nil {
					return err
				}
				// The hour stands for a clock that is set back before the waiting change writes.
				return tx.QueryRow(txCtx, `UPDATE public.sources SET updated_at = clock_timestamp() + interval '1 hour' WHERE id = $1 RETURNING updated_at`, source.ID).Scan(&committed)
			})
			if got := <-changed; got.err != nil || !got.source.UpdatedAt.After(committed) {
				t.Errorf("%s = updated_at %s, error = %v, want it after %s", step.name, got.source.UpdatedAt, got.err, committed)
			}
		}
	})

	t.Run("a change holds off intake but not foreign key checks", func(t *testing.T) {
		source := env.createSource(ctx, t, tc, "Holds", "custom_hmac", mapped)
		env.inTenantTx(ctx, t, tc, func(txCtx context.Context, tx pgx.Tx) error {
			if _, err := sqlcgen.New(tx).GetSourceByIDForUpdate(txCtx, source.ID); err != nil {
				return err
			}
			inShortTx := func(fn func(ctx context.Context, q *sqlcgen.Queries) error) error {
				return db.WithTenantTx(ctx, env.app, tc, func(ctx context.Context, tx pgx.Tx) error {
					if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
						return err
					}
					return fn(ctx, sqlcgen.New(tx))
				})
			}
			if err := inShortTx(func(ctx context.Context, q *sqlcgen.Queries) error {
				_, err := q.InsertRawEventDedup(ctx, sqlcgen.InsertRawEventDedupParams{
					TenantID: tc.TenantID, Environment: string(tc.Environment), SourceID: source.ID,
					ExternalEventID: "evt_017", RawEventID: uuid.Must(uuid.NewV7()),
				})
				return err
			}); err != nil {
				t.Errorf("insert that references a locked source error = %v, want it to pass", err)
			}
			err := inShortTx(func(ctx context.Context, q *sqlcgen.Queries) error {
				_, err := q.CheckSourceForIngest(ctx, source.ID)
				return err
			})
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
				t.Errorf("CheckSourceForIngest() on a locked source error = %v, want lock_not_available", err)
			}
			return nil
		})
	})
}
