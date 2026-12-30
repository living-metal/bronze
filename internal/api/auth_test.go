package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ratelimit"
)

// wantOperationScope names the scope each operation needs, by operation ID. "" means public.
// It is written by hand so that the test does not depend on the rules it checks.
var wantOperationScope = map[string]string{
	"get-healthz":    "",
	"get-readyz":     "",
	"ingest-webhook": "",

	"list-events":              "read",
	"get-event":                "read",
	"list-transactions":        "read",
	"get-transaction":          "read",
	"list-transaction-entries": "read",
	"list-observations":        "read",

	"list-routes":          "read",
	"get-route":            "read",
	"list-route-revisions": "read",
	"create-route":         "admin",
	"update-route":         "admin",
	"set-route-status":     "admin",
	"rotate-route-secret":  "admin",

	"list-deliveries":        "read",
	"get-delivery":           "read",
	"list-delivery-attempts": "read",
	"list-dlq-entries":       "read",
	"get-dlq-entry":          "read",
	"replay-dlq":             "replay",

	"create-api-key": "admin",
	"list-api-keys":  "admin",
	"revoke-api-key": "admin",

	"list-sources":           "read",
	"get-source":             "read",
	"create-source":          "admin",
	"update-source":          "admin",
	"set-source-status":      "admin",
	"rotate-source-secret":   "admin",
	"finish-source-rotation": "admin",
}

func TestEveryOperationHasAnAccessRule(t *testing.T) {
	t.Parallel()

	raw, err := New(Options{}).OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string                `json:"operationId"`
			Security    []map[string][]string `json:"security"`
			Responses   map[string]any        `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("OpenAPI JSON invalid: %v", err)
	}

	id := uuid.Must(uuid.NewV7()).String()
	withIDs := strings.NewReplacer("{id}", id, "{source_id}", id)
	operations := 0
	for template, methods := range doc.Paths {
		path := withIDs.Replace(template)
		for method, op := range methods {
			operations++
			method = strings.ToUpper(method)
			want, listed := wantOperationScope[op.OperationID]
			if !listed {
				t.Errorf("%s %s: operation %q is missing from wantOperationScope", method, template, op.OperationID)
				continue
			}
			if scope, explicit := requiredScopeForAPIRequest(method, path); scope != want || !explicit {
				t.Errorf("%s %s: rule = (%q, explicit %t), want (%q, explicit true)", method, template, scope, explicit, want)
			}
			if want == "" {
				continue
			}

			if len(op.Security) != 1 || op.Security[0][bearerSecuritySchemeName] == nil {
				t.Errorf("%s %s: security = %v, want %s", method, template, op.Security, bearerSecuritySchemeName)
			}
			if op.Responses["429"] == nil {
				t.Errorf("%s %s: no documented 429 response", method, template)
			}
			for _, scope := range []string{"read", "ingest", "replay", "payload", "admin"} {
				rec := callAPI(t, Options{Authenticator: stubAuthenticator{key: scopedKey(scope)}}, method, path, "")
				allowed := scope == want || (scope == "admin" && want != "payload")
				if (rec.Code == http.StatusForbidden) == allowed {
					t.Errorf("%s %s with a %s key = %d, want allowed = %t", method, template, scope, rec.Code, allowed)
				}
				if !allowed && !strings.Contains(rec.Body.String(), `api key lacks required scope \"`+want+`\"`) {
					t.Errorf("%s %s with a %s key: body = %s, want it to name the scope %q", method, template, scope, rec.Body, want)
				}
			}
		}
	}
	if operations != len(wantOperationScope) {
		t.Errorf("the API has %d operations, wantOperationScope lists %d", operations, len(wantOperationScope))
	}
}

func TestAPIDeniesUnknownPaths(t *testing.T) {
	t.Parallel()

	ingest := "/v1/ingest/" + uuid.Must(uuid.NewV7()).String()
	for _, tc := range []struct {
		method, path string
		scope        string // "" sends no key
		want         int
	}{
		{http.MethodGet, "/v1/unknown", "", http.StatusUnauthorized},
		{http.MethodGet, "/v1/", "", http.StatusUnauthorized},
		{http.MethodGet, "/v1", "", http.StatusUnauthorized},
		{http.MethodGet, "/v1/unknown", "read", http.StatusForbidden},
		{http.MethodGet, "/v1/unknown", "admin", http.StatusNotFound},
		{http.MethodGet, ingest, "", http.StatusUnauthorized},
		{http.MethodPost, ingest + "/extra", "", http.StatusUnauthorized},
		{http.MethodPost, "/v1/ingest/", "", http.StatusUnauthorized},
		{http.MethodPost, ingest, "", http.StatusAccepted}, // only the ingester answers 202
		// The access check and the router read these paths differently. Cleaning paths for only one of them would open a gap.
		{http.MethodGet, "//v1/routes", "", http.StatusNotFound},
		{http.MethodGet, "/v1%2Froutes", "", http.StatusUnauthorized},
		{http.MethodPost, ingest + "%2Fextra", "", http.StatusUnauthorized},
		{http.MethodGet, "/healthz", "", http.StatusOK},
		{http.MethodGet, "/openapi.json", "", http.StatusOK},
		{http.MethodGet, "/docs", "", http.StatusOK},
	} {
		srv := New(Options{Ingester: stubIngester{}, Authenticator: stubAuthenticator{key: scopedKey(tc.scope)}})
		req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, strings.NewReader(`{}`))
		if tc.scope != "" {
			req.Header.Set("Authorization", "Bearer brz_test_12345678_secret")
		}
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s with scope %q = %d (body=%s), want %d", tc.method, tc.path, tc.scope, rec.Code, rec.Body, tc.want)
		}
	}
}

func TestAPIRateLimit(t *testing.T) {
	t.Parallel()

	limiter := ratelimit.NewTenantLimiter(1) // burst 2
	sandbox := scopedKey("read")
	live := sandbox
	live.Environment = db.EnvLive

	for i, step := range []struct {
		name   string
		auth   stubAuthenticator
		method string
		want   int
	}{
		{"bad key", stubAuthenticator{key: sandbox, err: ErrUnauthorized}, http.MethodGet, http.StatusUnauthorized},
		{"bad key", stubAuthenticator{key: sandbox, err: ErrUnauthorized}, http.MethodGet, http.StatusUnauthorized},
		{"sandbox", stubAuthenticator{key: sandbox}, http.MethodGet, http.StatusOK},
		{"sandbox, missing scope", stubAuthenticator{key: sandbox}, http.MethodPost, http.StatusForbidden},
		{"sandbox, over the limit", stubAuthenticator{key: sandbox}, http.MethodGet, http.StatusTooManyRequests},
		{"live", stubAuthenticator{key: live}, http.MethodGet, http.StatusOK},
		{"live", stubAuthenticator{key: live}, http.MethodGet, http.StatusOK},
		{"live, over the limit", stubAuthenticator{key: live}, http.MethodGet, http.StatusTooManyRequests},
	} {
		rec := callAPI(t, Options{Authenticator: step.auth, Routes: &stubRoutes{}, TenantLimiter: limiter}, step.method, "/v1/routes", "")
		if rec.Code != step.want {
			t.Fatalf("request %d (%s) = %d (body=%s), want %d", i+1, step.name, rec.Code, rec.Body, step.want)
		}
		if step.want != http.StatusTooManyRequests {
			continue
		}
		if got := rec.Header().Get("Retry-After"); got != "1" {
			t.Fatalf("request %d Retry-After = %q, want 1", i+1, got)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/problem+json" || !strings.Contains(rec.Body.String(), `"status":429`) {
			t.Fatalf("request %d = %s %s, want a 429 problem", i+1, got, rec.Body)
		}
	}
}

// A leaked key that uses up the tenant's limit must not stop an admin from finding and revoking it.
func TestAPIRateLimitNeverBlocksRevoking(t *testing.T) {
	t.Parallel()

	leaked := scopedKey("read")
	admin := leaked
	admin.Scopes = []string{"admin"}
	limiter := ratelimit.NewTenantLimiter(1)
	later := time.Now().Add(time.Hour) // the limiter ignores earlier times, so the bucket stays empty
	for range 2 {
		limiter.Allow(leaked.TenantContext(), later)
	}

	revoke := "/v1/api-keys/" + uuid.Must(uuid.NewV7()).String() + "/revoke"
	for _, tc := range []struct {
		key          db.AuthenticatedAPIKey
		method, path string
		body         string
		want         int
	}{
		{admin, http.MethodGet, "/v1/api-keys", "", http.StatusOK},
		{admin, http.MethodPost, revoke, "", http.StatusOK},
		{admin, http.MethodPost, "/v1/api-keys", createKeyBody, http.StatusTooManyRequests},
		{admin, http.MethodGet, "/v1/routes", "", http.StatusTooManyRequests},
		{admin, http.MethodPost, "/v1/api-keys//revoke", "", http.StatusTooManyRequests},
		{admin, http.MethodPost, "/v1/api-keys/a/b/revoke", "", http.StatusTooManyRequests},
		{leaked, http.MethodGet, "/v1/api-keys", "", http.StatusTooManyRequests},
		{leaked, http.MethodPost, revoke, "", http.StatusTooManyRequests},
	} {
		opts := Options{Authenticator: stubAuthenticator{key: tc.key}, Keys: &stubKeys{}, Routes: &stubRoutes{}, TenantLimiter: limiter}
		if rec := callAPI(t, opts, tc.method, tc.path, tc.body); rec.Code != tc.want {
			t.Errorf("%s %s with a %v key over the limit = %d (body=%s), want %d", tc.method, tc.path, tc.key.Scopes, rec.Code, rec.Body, tc.want)
		}
	}
}

func TestErrorResponsesNeverEchoInput(t *testing.T) {
	t.Parallel()

	const canary = "synthetic-canary"
	opts := Options{Authenticator: stubAuthenticator{key: scopedKey("admin")}, Routes: &stubRoutes{}}
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"wrong type":       {`{"name":"Billing","destination_url":"https://a.example","max_attempts":"` + canary + `"}`, 422},
		"too long":         {`{"name":"` + strings.Repeat(canary, 9) + `","destination_url":"https://a.example"}`, 422},
		"unknown property": {`{"name":"Billing","destination_url":"https://a.example","unknown":"` + canary + `"}`, 422},
		"missing field":    {`{"name":"` + canary + `"}`, 422},
		"cut off":          {`{"name":"` + canary, 400},
	} {
		rec := callAPI(t, opts, http.MethodPost, "/v1/routes", tc.body)
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), `"location":"body`) {
			t.Errorf("%s = %d (body=%s), want %d with a location", name, rec.Code, rec.Body, tc.want)
		}
		if strings.Contains(rec.Body.String(), canary) {
			t.Errorf("%s: response echoes the input: %s", name, rec.Body)
		}
	}
}
