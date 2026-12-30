package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/logging"
)

var testEncryptionKey = strings.Repeat("17", 32)

type cliTestEnv struct {
	migratorURL string
	appURL      string
	app         *pgxpool.Pool
}

func setupCLIIntegrationEnv(t *testing.T) cliTestEnv {
	t.Helper()

	env := cliTestEnv{migratorURL: os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL"), appURL: os.Getenv("BRONZE_TEST_APP_DATABASE_URL")}
	if env.migratorURL == "" || env.appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres CLI integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()
	migrator, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(env.migratorURL), MaxConns: 1})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	defer migrator.Close()
	if env.app, err = db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(env.appURL), MaxConns: 4}); err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(env.app.Close)
	if dbErr := db.VerifyDisposableTestDB(ctx, migrator, env.app); dbErr != nil {
		t.Fatalf("VerifyDisposableTestDB() error = %v", dbErr)
	}
	if _, _, migrateErr := runBronze(t, map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": env.migratorURL}, "migrate", "up"); migrateErr != nil {
		t.Fatalf("bronze migrate up error = %v", migrateErr)
	}
	return env
}

// lostAnswer lets an insert commit, then replaces PostgreSQL's answer and ends the connection.
type lostAnswer struct {
	net.Conn
	instead []byte
}

func (c lostAnswer) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if bytes.Contains(b[:n], []byte("INSERT 0 1")) {
		return copy(b, c.instead), io.EOF
	}
	return n, err
}

// throughLostAnswer returns databaseURL behind a proxy that takes one connection and loses the answer to its insert.
func throughLostAnswer(t *testing.T, databaseURL string) string {
	t.Helper()
	target, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal("the test database URL is invalid")
	}
	instead, err := (&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: "57P01", Message: "synthetic \x1b[31mshutdown"}).Encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	address := target.Host
	target.Host = listener.Addr().String()
	go func() {
		client, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer client.Close()
		server, dialErr := (&net.Dialer{}).DialContext(t.Context(), "tcp", address)
		if dialErr != nil {
			return
		}
		defer server.Close()
		go io.Copy(server, client)                   //nolint:errcheck // ends when either side closes
		io.Copy(client, lostAnswer{server, instead}) //nolint:errcheck // ends with the lost answer
	}()
	return target.String()
}

func TestCLIIntegration_TenantsCommands(t *testing.T) {
	env := setupCLIIntegrationEnv(t)
	asMigrator := map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": env.migratorURL}
	asApp := map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": env.appURL}
	auth, err := api.NewPostgresKeyAuthenticator(env.app)
	if err != nil {
		t.Fatal(err)
	}

	slug := "cli-" + uuid.NewString()[24:]
	path := filepath.Join(t.TempDir(), "ops.jsonl")
	createTenant := []string{"tenants", "create", "--slug", slug, "--name", "Acme"}
	createKey := func(tenant, environment string) []string {
		return []string{"tenants", "create-key", "--tenant", tenant, "--environment", environment, "--name", "ops", "--scopes", "admin,payload", "--secrets-out", path}
	}

	_, _, err = runBronze(t, asApp, createTenant...)
	wantInError(t, err, "role must be bronze_migrator")
	stdout, stderr, err := runBronze(t, asMigrator, createTenant...)
	if err != nil || stderr != "◎ Bronze  tenants create\n" || !regexp.MustCompile(`^ID +SLUG +NAME +STATUS\n[0-9a-f-]{36}  `+slug+`  Acme  active\n$`).MatchString(stdout) {
		t.Fatalf("tenants create: stdout, stderr, error = %q, %q, %v", stdout, stderr, err)
	}

	for _, tc := range []struct {
		vars map[string]string
		args []string
		want string
	}{
		{asMigrator, createTenant, "slug is already taken"},
		{nil, createTenant, "BRONZE_MIGRATOR_DATABASE_URL"},
		{asApp, createKey(slug, "live"), "role must be bronze_migrator"},
		{asMigrator, createKey("cli-unknown", "live"), "tenant not found"},
		{asMigrator, createKey(slug, "staging"), "--environment"},
		{asMigrator, createKey(slug, "live")[:10], "--secrets-out"}, // the last flag is missing
	} {
		if stdout, _, err = runBronze(t, tc.vars, tc.args...); stdout != "" {
			t.Errorf("%v: stdout = %q, want nothing", tc.args, stdout)
		}
		wantInError(t, err, tc.want)
		wantNoFile(t, path)
	}

	// The insert commits, but its answer never arrives.
	_, _, err = runBronze(t, map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": throughLostAnswer(t, env.migratorURL)}, createKey(slug, "live")...)
	wantInError(t, err, "may have been created", "synthetic \ufffd[31mshutdown", `"ops"`, "bronze keys revoke ")
	wantNoFile(t, path)
	_, lostID, _ := strings.Cut(fmt.Sprint(err), "bronze keys revoke ")

	stdout, stderr, err = runBronze(t, asMigrator, createKey(slug, "live")...)
	if err != nil || stderr != "◎ Bronze  live  tenants create-key\n" {
		t.Fatalf("tenants create-key: stderr, error = %q, %v", stderr, err)
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line secretLine
	if err = json.Unmarshal(file, &line); err != nil || line.Type != "api_key" || line.Name != "ops" {
		t.Fatalf("secrets file holds type %q and name %q, %v", line.Type, line.Name, err)
	}
	key, err := auth.Authenticate(t.Context(), line.Secret)
	if err != nil || key.APIKeyID.String() != line.ID || key.TenantContext().Environment != db.EnvLive || !slices.Equal(key.Scopes, []string{"admin", "payload"}) {
		t.Errorf("the saved key has ID %s, environment %s and scopes %v, %v", key.APIKeyID, key.TenantContext().Environment, key.Scopes, err)
	}
	if !strings.Contains(stdout, line.ID+"  ops  ") || !strings.Contains(stdout, "never") || strings.Contains(stdout, line.Secret) {
		t.Error("stdout lacks the key's ID, name or expiry, or contains the key")
	}

	service, err := access.NewPostgresKeyService(env.app)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.ListKeys(t.Context(), key.TenantContext(), nil, 0)
	if err != nil || len(page.Data) != 2 || page.Data[0].ID.String() != line.ID || page.Data[1].ID.String() != lostID {
		t.Errorf("stored keys = %+v, %v, want %s and the lost %s", page.Data, err, line.ID, lostID)
	}
}

// serve runs the API as bronze serve wires it from vars. Close the server before reading its log.
func serve(t *testing.T, pool *pgxpool.Pool, vars map[string]string) (server *httptest.Server, log *bytes.Buffer) {
	t.Helper()
	cfg, err := config.Load(lookupIn(vars))
	if err != nil {
		t.Fatal(err)
	}
	log = &bytes.Buffer{}
	logger, err := logging.New(log, "debug", "json")
	if err != nil {
		t.Fatal(err)
	}
	opts, stop, err := wireAPI(t.Context(), cfg, logger, pool)
	if err != nil {
		t.Fatalf("wireAPI() error = %v", err)
	}
	t.Cleanup(stop)
	server = httptest.NewServer(api.New(opts).Router)
	t.Cleanup(server.Close)
	return server, log
}

// statusOf sends one request and returns the status of the answer.
func statusOf(t *testing.T, method, target string, header http.Header, body string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = header
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err = resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// sendWebhook sends a synthetic Stripe event signed with secret, as the provider does.
func sendWebhook(t *testing.T, webhookURL, secret, eventID string) int {
	t.Helper()
	body := `{"id":"` + eventID + `","type":"payment_intent.succeeded"}`
	return statusOf(t, http.MethodPost, webhookURL, http.Header{
		"Stripe-Signature": {ingest.ComputeStripeSignatureHeader([]byte(secret), time.Now(), []byte(body))},
	}, body)
}

func bearer(key string) http.Header { return http.Header{"Authorization": {"Bearer " + key}} }

// operator runs bronze commands against one server and keeps everything they print and every key they save.
type operator struct {
	vars   map[string]string
	output strings.Builder
	keys   []string
}

// run runs a command with key as BRONZE_API_KEY and stdin as its input.
func (o *operator) run(t *testing.T, key, stdin string, args ...string) (stdout string, err error) {
	t.Helper()
	o.vars["BRONZE_API_KEY"] = key
	stdout, stderr, err := runBronzeWithInput(t, o.vars, strings.NewReader(stdin), args...)
	fmt.Fprintln(&o.output, stdout, stderr, err)
	return stdout, err
}

// must is run for a command that has to succeed.
func (o *operator) must(t *testing.T, key, stdin string, args ...string) (stdout string) {
	t.Helper()
	stdout, err := o.run(t, key, stdin, args...)
	if err != nil {
		t.Fatalf("bronze %s %s: %v", args[0], args[1], err)
	}
	return stdout
}

// newKey runs a command that creates a key and returns the key that it saved.
func (o *operator) newKey(t *testing.T, key string, args ...string) (id, secret string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.jsonl")
	o.must(t, key, "", append(args, "--secrets-out", path)...)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets file: %v, %v, want mode 0600", info, err)
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var line secretLine
	if err = json.Unmarshal(file, &line); err != nil || line.Secret == "" {
		t.Fatalf("the secrets file does not hold a key: %v", err)
	}
	o.keys = append(o.keys, line.Secret)
	return line.ID, line.Secret
}

func TestCLIIntegration_AccessWorkflow(t *testing.T) {
	const firstSecret, secondSecret = "whsec_synthetic-canary-one", "whsec_synthetic-canary-two"
	env := setupCLIIntegrationEnv(t)
	server, serverLog := serve(t, env.app, map[string]string{"BRONZE_ENCRYPTION_KEY": testEncryptionKey})
	op := &operator{vars: map[string]string{"BRONZE_API_URL": server.URL, "BRONZE_MIGRATOR_DATABASE_URL": env.migratorURL}}

	// The first key of a new tenant works.
	slug := "cli-" + uuid.NewString()[24:]
	op.must(t, "", "", "tenants", "create", "--slug", slug, "--name", "Acme")
	_, admin := op.newKey(t, "", "tenants", "create-key", "--tenant", slug, "--environment", "sandbox", "--name", "ops", "--scopes", "admin")
	op.must(t, admin, "", "sources", "list")

	// admin does not include payload, so this key cannot give it out.
	refused := filepath.Join(t.TempDir(), "refused.jsonl")
	_, err := op.run(t, admin, "", "keys", "create", "--name", "audit", "--scopes", "payload", "--secrets-out", refused)
	wantInError(t, err, "HTTP 403", `"payload"`)
	wantNoFile(t, refused)

	// The on-call key can look but not change.
	oncallID, oncall := op.newKey(t, admin, "keys", "create", "--name", "oncall", "--scopes", "read,replay")
	op.must(t, oncall, "", "sources", "list")
	create := []string{"sources", "create", "--name", "card payments", "--provider", "stripe", "--secret-stdin"}
	_, err = op.run(t, oncall, firstSecret+"\n", create...)
	wantInError(t, err, "HTTP 403", `"admin"`)

	// A webhook sent to the printed URL is accepted once.
	row := strings.Fields(op.must(t, admin, firstSecret+"\n", create...))
	webhookURL := row[len(row)-1]
	sourceID := webhookURL[strings.LastIndex(webhookURL, "/")+1:]
	if want := server.URL + "/v1/ingest/" + uuid.MustParse(sourceID).String(); webhookURL != want {
		t.Fatalf("webhook URL = %s, want %s", webhookURL, want)
	}
	events := 0
	wantWebhook := func(what, secret string, want int) {
		t.Helper()
		events++
		if got := sendWebhook(t, webhookURL, secret, fmt.Sprintf("evt_%03d", events)); got != want {
			t.Errorf("webhook %s: HTTP %d, want %d", what, got, want)
		}
	}
	wantWebhook("to a new source", firstSecret, http.StatusAccepted)
	if got := sendWebhook(t, webhookURL, firstSecret, "evt_001"); got != http.StatusOK {
		t.Errorf("repeated webhook: HTTP %d, want 200", got)
	}

	// Every status change applies to the very next webhook.
	op.must(t, admin, "", "sources", "pause", "card payments")
	wantWebhook("after pause", firstSecret, http.StatusServiceUnavailable) // clears the cached active source
	wantWebhook("while paused", firstSecret, http.StatusServiceUnavailable)
	op.must(t, admin, "", "sources", "resume", "card payments")
	wantWebhook("after resume", firstSecret, http.StatusAccepted)
	op.must(t, admin, "", "sources", "disable", "card payments")
	wantWebhook("after disable", firstSecret, http.StatusNotFound)
	op.must(t, admin, "", "sources", "resume", "card payments")
	wantWebhook("after disable and resume", firstSecret, http.StatusAccepted)

	// Both secrets are valid until the rotation is finished.
	rotate := []string{"sources", "rotate-secret", "card payments", "--secret-stdin"}
	op.must(t, admin, secondSecret+"\n", rotate...)
	wantWebhook("with the new secret", secondSecret, http.StatusAccepted)
	wantWebhook("with the previous secret", firstSecret, http.StatusAccepted)
	_, err = op.run(t, admin, "whsec_synthetic-canary-three\n", rotate...)
	wantInError(t, err, "HTTP 409", "already in progress", "pause the source, finish the rotation, rotate to the secret it signs with now, finish again, then resume")
	op.must(t, admin, "", "sources", "finish-rotation", "card payments")
	wantWebhook("with the previous secret after finish-rotation", firstSecret, http.StatusUnauthorized)
	wantWebhook("with the new secret after finish-rotation", secondSecret, http.StatusAccepted)

	// What the refusal advises after a rotation to a wrong secret: no webhook is rejected on the way.
	op.must(t, admin, "whsec_synthetic-canary-wrong\n", rotate...)
	op.must(t, admin, "", "sources", "pause", "card payments")
	op.must(t, admin, "", "sources", "finish-rotation", "card payments")
	wantWebhook("while the wrong secret is alone", secondSecret, http.StatusServiceUnavailable)
	op.must(t, admin, secondSecret+"\n", rotate...)
	op.must(t, admin, "", "sources", "finish-rotation", "card payments")
	op.must(t, admin, "", "sources", "resume", "card payments")
	wantWebhook("with the restored secret", secondSecret, http.StatusAccepted)
	wantWebhook("with the dropped wrong secret", "whsec_synthetic-canary-wrong", http.StatusUnauthorized)

	// The other environment and another tenant see nothing.
	other := "cli-" + uuid.NewString()[24:]
	op.must(t, "", "", "tenants", "create", "--slug", other, "--name", "Other")
	_, live := op.newKey(t, "", "tenants", "create-key", "--tenant", slug, "--environment", "live", "--name", "ops", "--scopes", "admin")
	_, stranger := op.newKey(t, "", "tenants", "create-key", "--tenant", other, "--environment", "sandbox", "--name", "ops", "--scopes", "admin")
	for name, key := range map[string]string{"live key": live, "key of another tenant": stranger} {
		if list := op.must(t, key, "", "sources", "list", "--json"); !strings.Contains(list, `"data":[]`) {
			t.Errorf("sources list with a %s = %s, want none", name, list)
		}
		_, err = op.run(t, key, "", "sources", "get", sourceID)
		wantInError(t, err, "HTTP 404", "source not found")
	}

	// A revoked key stops working.
	op.must(t, admin, "", "keys", "revoke", oncallID)
	_, err = op.run(t, oncall, "", "sources", "list")
	wantInError(t, err, "HTTP 401")

	server.Close()
	if !strings.Contains(serverLog.String(), "/v1/ingest/{source_id}") {
		t.Error("the server log does not show the webhooks")
	}
	for _, secret := range append(op.keys, "synthetic-canary") {
		if strings.Contains(serverLog.String(), secret) {
			t.Error("the server log contains a key or a signing secret")
		}
		if strings.Contains(op.output.String(), secret) {
			t.Error("the output of a command contains a key or a signing secret")
		}
	}
}

func TestCLIIntegration_ServeLimitsTenants(t *testing.T) {
	env := setupCLIIntegrationEnv(t)
	limitedAPI, _ := serve(t, env.app, map[string]string{"BRONZE_ENCRYPTION_KEY": testEncryptionKey, "BRONZE_TENANT_API_RATE_LIMIT": "1"})
	limitedIngest, _ := serve(t, env.app, map[string]string{"BRONZE_ENCRYPTION_KEY": testEncryptionKey, "BRONZE_TENANT_INGEST_RATE_LIMIT": "1"})
	op := &operator{vars: map[string]string{"BRONZE_API_URL": limitedIngest.URL, "BRONZE_MIGRATOR_DATABASE_URL": env.migratorURL}}
	slug := "cli-" + uuid.NewString()[24:]
	op.must(t, "", "", "tenants", "create", "--slug", slug, "--name", "Acme")
	_, key := op.newKey(t, "", "tenants", "create-key", "--tenant", slug, "--environment", "sandbox", "--name", "ops", "--scopes", "admin")
	row := strings.Fields(op.must(t, key, testSourceSecret, "sources", "create", "--name", "card payments", "--provider", "stripe", "--secret-stdin"))
	ingestPath := strings.TrimPrefix(row[len(row)-1], limitedIngest.URL)

	apiRequest := func(server *httptest.Server, _ int) int {
		return statusOf(t, http.MethodGet, server.URL+"/v1/sources", bearer(key), "")
	}
	webhook := func(server *httptest.Server, i int) int {
		return sendWebhook(t, server.URL+ingestPath, testSourceSecret, fmt.Sprintf("evt_%03d", i))
	}
	for _, tc := range []struct {
		name        string
		server      *httptest.Server
		send        func(server *httptest.Server, i int) int
		wantLimited bool
	}{
		{"API request with an API limit", limitedAPI, apiRequest, true},
		{"webhook with an API limit", limitedAPI, webhook, false},
		{"API request with a webhook limit", limitedIngest, apiRequest, false}, // the default limit is higher
		{"webhook with a webhook limit", limitedIngest, webhook, true},
	} {
		got := 0
		for i := 0; i < 20 && got != http.StatusTooManyRequests; i++ { // the burst is 2, but a slow machine refills it
			got = tc.send(tc.server, i)
		}
		if limited := got == http.StatusTooManyRequests; limited != tc.wantLimited || (!limited && got >= 300) {
			t.Errorf("last %s: HTTP %d, want limited = %t", tc.name, got, tc.wantLimited)
		}
	}
}

// A service that is not configured must be a nil interface. A nil pointer in it would panic instead of answering 503.
func TestCLIIntegration_ServeWithoutConfiguredServices(t *testing.T) {
	env := setupCLIIntegrationEnv(t)
	op := &operator{vars: map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": env.migratorURL}}
	slug := "cli-" + uuid.NewString()[24:]
	op.must(t, "", "", "tenants", "create", "--slug", slug, "--name", "Acme")
	_, key := op.newKey(t, "", "tenants", "create-key", "--tenant", slug, "--environment", "sandbox", "--name", "ops", "--scopes", "admin")

	noEncryptionKey, serverLog := serve(t, env.app, nil)
	if warning := serverLog.String(); !strings.Contains(warning, "/v1/sources") {
		t.Errorf("the missing-key warning does not name /v1/sources: %s", warning)
	}
	noDatabase, _ := serve(t, nil, nil)
	for _, tc := range []struct {
		server *httptest.Server
		method string
		path   string
		want   int
	}{
		{noEncryptionKey, http.MethodGet, "/v1/api-keys", http.StatusOK},
		{noEncryptionKey, http.MethodGet, "/v1/deliveries", http.StatusOK},
		{noEncryptionKey, http.MethodGet, "/v1/sources", http.StatusServiceUnavailable},
		{noEncryptionKey, http.MethodGet, "/v1/routes", http.StatusServiceUnavailable},
		{noEncryptionKey, http.MethodPost, "/v1/ingest/" + testSourceID, http.StatusServiceUnavailable},
		{noEncryptionKey, http.MethodGet, "/readyz", http.StatusServiceUnavailable},
		{noDatabase, http.MethodGet, "/v1/api-keys", http.StatusServiceUnavailable},
		{noDatabase, http.MethodPost, "/v1/ingest/" + testSourceID, http.StatusServiceUnavailable},
		{noDatabase, http.MethodGet, "/readyz", http.StatusServiceUnavailable},
		{noDatabase, http.MethodGet, "/healthz", http.StatusOK},
	} {
		if got := statusOf(t, tc.method, tc.server.URL+tc.path, bearer(key), ""); got != tc.want {
			t.Errorf("%s %s without a database = %t: HTTP %d, want %d", tc.method, tc.path, tc.server == noDatabase, got, tc.want)
		}
	}
}
