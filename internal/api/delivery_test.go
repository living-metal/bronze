package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/routing"
)

const stubSigningSecret = "synthetic-signing-secret"

type stubRoutes struct {
	err error

	calls      int
	tenant     db.TenantContext
	created    routing.CreateRouteInput
	updated    routing.UpdateRouteInput
	lastFilter routing.RouteFilter
	lastStatus string
}

func stubRoute() routing.RouteRecord {
	return routing.RouteRecord{Name: "Billing", Status: routing.StatusActive, Filter: json.RawMessage(`{"currencies":["USD"]}`)}
}

func (s *stubRoutes) called(tc db.TenantContext) error {
	s.calls++
	s.tenant = tc
	return s.err
}

func (s *stubRoutes) CreateRoute(_ context.Context, tc db.TenantContext, in routing.CreateRouteInput) (routing.CreateRouteResult, error) {
	s.created = in
	return routing.CreateRouteResult{Route: stubRoute(), SigningSecret: stubSigningSecret}, s.called(tc)
}

func (s *stubRoutes) GetRoute(_ context.Context, tc db.TenantContext, _ uuid.UUID) (routing.RouteRecord, error) {
	return stubRoute(), s.called(tc)
}

func (s *stubRoutes) ListRoutes(_ context.Context, tc db.TenantContext, filter routing.RouteFilter) (routing.RoutePage, error) {
	s.lastFilter = filter
	return routing.RoutePage{Data: []routing.RouteRecord{stubRoute()}}, s.called(tc)
}

func (s *stubRoutes) UpdateRoute(_ context.Context, tc db.TenantContext, _ uuid.UUID, in routing.UpdateRouteInput) (routing.RouteRecord, error) {
	s.updated = in
	return stubRoute(), s.called(tc)
}

func (s *stubRoutes) SetRouteStatus(_ context.Context, tc db.TenantContext, _ uuid.UUID, status string) (routing.SetStatusResult, error) {
	s.lastStatus = status
	return routing.SetStatusResult{Route: stubRoute(), PausedDeliveries: 3}, s.called(tc)
}

func (s *stubRoutes) ListRouteRevisions(_ context.Context, tc db.TenantContext, _ uuid.UUID) ([]routing.RouteRevisionRecord, error) {
	return []routing.RouteRevisionRecord{{Revision: 1, Filter: json.RawMessage(`{}`)}}, s.called(tc)
}

func (s *stubRoutes) RotateRouteSecret(_ context.Context, tc db.TenantContext, _ uuid.UUID) (routing.RotateSecretResult, error) {
	return routing.RotateSecretResult{Route: stubRoute(), SigningSecret: stubSigningSecret}, s.called(tc)
}

type stubDeliveries struct {
	err error

	lastDeliveryFilter delivery.DeliveryFilter
	lastDLQFilter      delivery.DLQFilter
}

func (s *stubDeliveries) ListDeliveries(_ context.Context, _ db.TenantContext, filter delivery.DeliveryFilter) (delivery.DeliveryPage, error) {
	s.lastDeliveryFilter = filter
	return delivery.DeliveryPage{Data: []delivery.DeliveryRecord{{Status: "delivered"}}}, s.err
}

func (s *stubDeliveries) GetDelivery(_ context.Context, _ db.TenantContext, _ uuid.UUID) (delivery.DeliveryRecord, error) {
	return delivery.DeliveryRecord{Status: "delivered"}, s.err
}

func (s *stubDeliveries) ListDeliveryAttempts(_ context.Context, _ db.TenantContext, _ uuid.UUID) ([]delivery.DeliveryAttemptRecord, error) {
	return []delivery.DeliveryAttemptRecord{{AttemptNumber: 1, Outcome: "failed"}, {AttemptNumber: 2, Outcome: "delivered"}}, s.err
}

func (s *stubDeliveries) ListDLQEntries(_ context.Context, _ db.TenantContext, filter delivery.DLQFilter) (delivery.DLQPage, error) {
	s.lastDLQFilter = filter
	return delivery.DLQPage{Data: []delivery.DLQRecord{{Status: "open"}}}, s.err
}

func (s *stubDeliveries) GetDLQEntry(_ context.Context, _ db.TenantContext, _ uuid.UUID) (delivery.DLQRecord, error) {
	return delivery.DLQRecord{Status: "open"}, s.err
}

type stubReplay struct {
	err error

	calls  int
	tenant db.TenantContext
	last   delivery.ReplayInput
}

func (s *stubReplay) ReplayDLQ(_ context.Context, tc db.TenantContext, in delivery.ReplayInput) (delivery.ReplayResult, error) {
	s.calls++
	s.tenant, s.last = tc, in
	return delivery.ReplayResult{DryRun: in.DryRun, EligibleCount: 1, Items: []delivery.ReplayPreviewItem{}}, s.err
}

func scopedKey(scopes ...string) db.AuthenticatedAPIKey {
	return db.AuthenticatedAPIKey{
		APIKeyID:    uuid.Must(uuid.NewV7()),
		TenantID:    uuid.Must(uuid.NewV7()),
		Environment: db.EnvSandbox,
		Scopes:      scopes,
	}
}

func callAPI(t *testing.T, opts Options, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer brz_test_12345678_secret")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	New(opts).Router.ServeHTTP(rec, req)
	return rec
}

type deliveryEndpoint struct {
	method, path, body string
	scope              string
	wantStatus         int
	wantBody           string
	notFound           error // the sentinel mapped to 404, nil for operations without a target record
}

func deliveryEndpoints() []deliveryEndpoint {
	id := uuid.Must(uuid.NewV7()).String()
	const createBody = `{"name":"Billing","destination_url":"https://billing.example.com/hooks"}`
	return []deliveryEndpoint{
		{http.MethodPost, "/v1/routes", createBody, "admin", 201, `"signing_secret":"` + stubSigningSecret + `"`, nil},
		{http.MethodGet, "/v1/routes", "", "read", 200, `"filter":{"currencies":["USD"]}`, nil},
		{http.MethodGet, "/v1/routes/" + id, "", "read", 200, `"filter":{"currencies":["USD"]}`, routing.ErrRouteNotFound},
		{http.MethodPatch, "/v1/routes/" + id, `{"max_attempts":3}`, "admin", 200, `"name":"Billing"`, routing.ErrRouteNotFound},
		{http.MethodPost, "/v1/routes/" + id + "/status", `{"status":"paused"}`, "admin", 200, `"paused_deliveries":3`, routing.ErrRouteNotFound},
		{http.MethodPost, "/v1/routes/" + id + "/rotate-secret", "", "admin", 200, `"signing_secret":"` + stubSigningSecret + `"`, routing.ErrRouteNotFound},
		{http.MethodGet, "/v1/routes/" + id + "/revisions", "", "read", 200, `"revision":1`, routing.ErrRouteNotFound},
		{http.MethodGet, "/v1/deliveries", "", "read", 200, `"status":"delivered"`, nil},
		{http.MethodGet, "/v1/deliveries/" + id, "", "read", 200, `"status":"delivered"`, delivery.ErrDeliveryNotFound},
		{http.MethodGet, "/v1/deliveries/" + id + "/attempts", "", "read", 200, `"attempt_number":2`, delivery.ErrDeliveryNotFound},
		{http.MethodGet, "/v1/dlq", "", "read", 200, `"status":"open"`, nil},
		{http.MethodGet, "/v1/dlq/" + id, "", "read", 200, `"status":"open"`, delivery.ErrDLQEntryNotFound},
		{http.MethodPost, "/v1/dlq/replay", `{"dry_run":true,"reason":"receiver fixed"}`, "replay", 200, `"dry_run":true`, nil},
	}
}

func TestDeliveryEndpointsScopesAndErrors(t *testing.T) {
	t.Parallel()

	for _, ep := range deliveryEndpoints() {
		t.Run(ep.method+" "+ep.path, func(t *testing.T) {
			t.Parallel()

			withErr := func(key db.AuthenticatedAPIKey, err error) Options {
				return Options{
					Authenticator: stubAuthenticator{key: key},
					Routes:        &stubRoutes{err: err},
					Deliveries:    &stubDeliveries{err: err},
					Replay:        &stubReplay{err: err},
				}
			}
			expect := func(name string, opts Options, want int) *httptest.ResponseRecorder {
				t.Helper()
				rec := callAPI(t, opts, ep.method, ep.path, ep.body)
				if rec.Code != want {
					t.Fatalf("%s = %d (body=%s), want %d", name, rec.Code, rec.Body, want)
				}
				if want >= 400 && !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
					t.Fatalf("%s content type = %q, want application/problem+json", name, rec.Header().Get("Content-Type"))
				}
				return rec
			}

			key := scopedKey(ep.scope)
			if rec := expect("required scope", withErr(key, nil), ep.wantStatus); !strings.Contains(rec.Body.String(), ep.wantBody) {
				t.Fatalf("body = %s, want it to contain %s", rec.Body, ep.wantBody)
			}
			for _, scope := range []string{"read", "replay", "admin", "ingest", "payload"} {
				if other := scopedKey(scope); !other.HasScope(ep.scope) {
					expect(scope+" key", withErr(other, nil), http.StatusForbidden)
				}
			}
			expect("unauthenticated", withErr(key, nil).withAuthError(ErrUnauthorized), http.StatusUnauthorized)
			expect("unconfigured service", Options{Authenticator: stubAuthenticator{key: key}}, http.StatusServiceUnavailable)
			if ep.notFound != nil {
				expect("missing record", withErr(key, fmt.Errorf("lookup: %w", ep.notFound)), http.StatusNotFound)
			}
			rec := expect("internal failure", withErr(key, errors.New("pq: private detail")), http.StatusInternalServerError)
			if strings.Contains(rec.Body.String(), "private detail") {
				t.Fatalf("500 body leaks the internal error: %s", rec.Body)
			}
		})
	}

	// The scopes named by the API contract, independent of HasScope.
	for _, ep := range deliveryEndpoints() {
		if ep.method == http.MethodGet {
			continue
		}
		opts := Options{Authenticator: stubAuthenticator{key: scopedKey("read")}}
		if rec := callAPI(t, opts, ep.method, ep.path, ep.body); rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with a read key = %d, want 403", ep.method, ep.path, rec.Code)
		}
	}
}

func (o Options) withAuthError(err error) Options {
	o.Authenticator = stubAuthenticator{err: err}
	return o
}

func TestRouteWritesPassInput(t *testing.T) {
	t.Parallel()

	key := scopedKey("admin")
	routes := &stubRoutes{}
	opts := Options{Authenticator: stubAuthenticator{key: key}, Routes: routes}
	routePath := "/v1/routes/" + uuid.Must(uuid.NewV7()).String()

	rec := callAPI(t, opts, http.MethodPost, "/v1/routes",
		`{"name":"Billing","destination_url":"https://billing.example.com/hooks","payload_mode":"raw","timeout_ms":2500,
		  "filter":{"currencies":["USD"],"min_amount_minor":9007199254740993}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d (body=%s), want 201", rec.Code, rec.Body)
	}
	in := routes.created
	if in.Name != "Billing" || in.DestinationURL != "https://billing.example.com/hooks" || in.PayloadMode != "raw" ||
		in.TimeoutMS != 2500 || in.MaxAttempts != 10 || in.MaxConcurrency != 10 || in.RateLimitPerSec != 100 ||
		in.BreakerFailureThreshold != 5 || in.BreakerCooldownSeconds != 30 {
		t.Fatalf("create input = %+v", in)
	}
	// Above 2^53, a float64 round trip would change the amount.
	if string(in.Filter) != `{"currencies":["USD"],"min_amount_minor":9007199254740993}` {
		t.Fatalf("create filter = %s", in.Filter)
	}
	if routes.tenant != key.TenantContext() {
		t.Fatalf("tenant = %+v, want the API key's %+v", routes.tenant, key.TenantContext())
	}

	rec = callAPI(t, opts, http.MethodPatch, routePath, `{"filter":{},"max_attempts":3}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch = %d (body=%s), want 200", rec.Code, rec.Body)
	}
	up := routes.updated
	if up.Filter == nil || string(*up.Filter) != `{}` || up.MaxAttempts == nil || *up.MaxAttempts != 3 {
		t.Fatalf("patch input = %+v", up)
	}
	if up.Name != nil || up.DestinationURL != nil || up.PayloadMode != nil || up.TimeoutMS != nil {
		t.Fatalf("patch set omitted fields: %+v", up)
	}

	if rec = callAPI(t, opts, http.MethodPost, routePath+"/status", `{"status":"disabled"}`); rec.Code != http.StatusOK || routes.lastStatus != "disabled" {
		t.Fatalf("status = (%d, %q), want (200, disabled)", rec.Code, routes.lastStatus)
	}

	calls := routes.calls
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPost, "/v1/routes", `{"name":"Billing"}`, 422},
		{http.MethodPost, "/v1/routes", `{"name":"Billing","destination_url":"https://a.example","max_attempts":51}`, 422},
		{http.MethodPost, "/v1/routes", `{"name":"Billing","destination_url":"https://a.example","filter":"USD"}`, 422},
		{http.MethodPost, "/v1/routes", `{"name":"Billing","destination_url":"https://a.example","unknown":1}`, 422},
		{http.MethodPatch, routePath, `{}`, 400},
		{http.MethodPatch, routePath, `{"filter":null}`, 400},
		{http.MethodPost, routePath + "/status", `{"status":"deleted"}`, 422},
		{http.MethodPatch, "/v1/routes/not-a-uuid", `{"max_attempts":3}`, 422},
	} {
		if rec = callAPI(t, opts, tc.method, tc.path, tc.body); rec.Code != tc.want {
			t.Fatalf("%s %s %s = %d (body=%s), want %d", tc.method, tc.path, tc.body, rec.Code, rec.Body, tc.want)
		}
	}
	if routes.calls != calls {
		t.Fatalf("invalid requests reached the service %d times", routes.calls-calls)
	}

	for _, sentinel := range []error{routing.ErrInvalidRoute, routing.ErrInvalidFilter} {
		opts.Routes = &stubRoutes{err: fmt.Errorf("%w: destination_url is blocked", sentinel)}
		for _, rec := range []*httptest.ResponseRecorder{
			callAPI(t, opts, http.MethodPost, "/v1/routes", `{"name":"Billing","destination_url":"http://127.0.0.1"}`),
			callAPI(t, opts, http.MethodPatch, routePath, `{"destination_url":"http://127.0.0.1"}`),
		} {
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "destination_url is blocked") {
				t.Fatalf("%v = %d (body=%s), want 400 with the reason", sentinel, rec.Code, rec.Body)
			}
		}
	}
}

func TestRawRouteWritesNeedPayloadScope(t *testing.T) {
	t.Parallel()

	const create = `{"name":"Billing","destination_url":"https://billing.example.com/hooks","payload_mode":"raw"}`
	routePath := "/v1/routes/" + uuid.Must(uuid.NewV7()).String()

	for _, tc := range []struct {
		scopes []string
		want   bool
	}{
		{[]string{"admin"}, false},
		{[]string{"admin", "payload"}, true},
	} {
		routes := &stubRoutes{}
		opts := Options{Authenticator: stubAuthenticator{key: scopedKey(tc.scopes...)}, Routes: routes}
		if rec := callAPI(t, opts, http.MethodPost, "/v1/routes", create); rec.Code != http.StatusCreated || routes.created.AllowRawPayload != tc.want {
			t.Fatalf("create with %v = %d, AllowRawPayload = %t, want 201 and %t", tc.scopes, rec.Code, routes.created.AllowRawPayload, tc.want)
		}
		if rec := callAPI(t, opts, http.MethodPatch, routePath, `{"payload_mode":"raw"}`); rec.Code != http.StatusOK || routes.updated.AllowRawPayload != tc.want {
			t.Fatalf("update with %v = %d, AllowRawPayload = %t, want 200 and %t", tc.scopes, rec.Code, routes.updated.AllowRawPayload, tc.want)
		}
	}

	opts := Options{
		Authenticator: stubAuthenticator{key: scopedKey("admin")},
		Routes:        &stubRoutes{err: fmt.Errorf("update route: %w", routing.ErrPayloadScopeRequired)},
	}
	for _, rec := range []*httptest.ResponseRecorder{
		callAPI(t, opts, http.MethodPost, "/v1/routes", create),
		callAPI(t, opts, http.MethodPatch, routePath, `{"payload_mode":"raw"}`),
	} {
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "payload") {
			t.Fatalf("refused raw route = %d (body=%s), want 403 naming payload", rec.Code, rec.Body)
		}
	}
}

func TestDeliveryListFilters(t *testing.T) {
	t.Parallel()

	routes, deliveries := &stubRoutes{}, &stubDeliveries{}
	opts := Options{Authenticator: stubAuthenticator{key: scopedKey("read")}, Routes: routes, Deliveries: deliveries}
	routeID, eventID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	cursorID := uuid.Must(uuid.NewV7())
	window := "&from=2026-03-01T00:00:00Z&to=2026-03-04T00:00:00Z&limit=10&cursor=" + ledger.EncodeCursor(from, cursorID)

	for _, path := range []string{
		"/v1/routes?status=paused&limit=10&cursor=" + ledger.EncodeCursor(from, cursorID),
		"/v1/deliveries?status=snoozed&route_id=" + routeID.String() + "&canonical_event_id=" + eventID.String() + window,
		"/v1/dlq?status=replayed",
		"/v1/dlq?status=open&route_id=" + routeID.String() + window,
	} {
		if rec := callAPI(t, opts, http.MethodGet, path, ""); rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d (body=%s), want 200", path, rec.Code, rec.Body)
		}
	}
	if f := routes.lastFilter; f.Status == nil || *f.Status != "paused" || f.Limit != 10 || f.Cursor == nil || f.Cursor.ID != cursorID {
		t.Fatalf("route filter = %+v", f)
	}
	if f := deliveries.lastDeliveryFilter; f.Status == nil || *f.Status != "snoozed" || f.RouteID == nil || *f.RouteID != routeID ||
		f.CanonicalEventID == nil || *f.CanonicalEventID != eventID || f.From == nil || !f.From.Equal(from) ||
		f.To == nil || f.Limit != 10 || f.Cursor == nil || f.Cursor.ID != cursorID {
		t.Fatalf("delivery filter = %+v", f)
	}
	if f := deliveries.lastDLQFilter; f.Status == nil || *f.Status != "open" || f.RouteID == nil || *f.RouteID != routeID ||
		f.From == nil || f.To == nil || f.Limit != 10 || f.Cursor == nil || f.Cursor.ID != cursorID {
		t.Fatalf("dlq filter = %+v", f)
	}

	for path, want := range map[string]int{
		"/v1/routes?cursor=not_valid!!!":                                   400,
		"/v1/deliveries?cursor=not_valid!!!":                               400,
		"/v1/dlq?cursor=not_valid!!!":                                      400,
		"/v1/deliveries?from=2026-03-04T00:00:00Z&to=2026-03-01T00:00:00Z": 400,
		"/v1/dlq?from=2026-03-04T00:00:00Z&to=2026-03-01T00:00:00Z":        400,
		"/v1/deliveries?route_id=nope":                                     422,
		"/v1/deliveries?status=lost":                                       422,
		"/v1/dlq?status=discarded":                                         422,
		"/v1/dlq?limit=101":                                                422,
		"/v1/dlq/not-a-uuid":                                               422,
	} {
		if rec := callAPI(t, opts, http.MethodGet, path, ""); rec.Code != want {
			t.Fatalf("GET %s = %d (body=%s), want %d", path, rec.Code, rec.Body, want)
		}
	}
}

func TestReplayDLQDerivesActorAndRejectsUnsafeRequests(t *testing.T) {
	t.Parallel()

	key := scopedKey("replay")
	replay := &stubReplay{}
	opts := Options{Authenticator: stubAuthenticator{key: key}, Replay: replay}
	routeID, eventID, dlqID := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	body := fmt.Sprintf(`{"dry_run":false,"reason":"receiver fixed","allow_revision_upgrade":true,"route_id":%q,
		"canonical_event_id":%q,"dlq_ids":[%q],"from":"2026-03-01T00:00:00Z","to":"2026-03-04T00:00:00Z","cursor":%q,"limit":25}`,
		routeID, eventID, dlqID, ledger.EncodeCursor(from, dlqID))
	if rec := callAPI(t, opts, http.MethodPost, "/v1/dlq/replay", body); rec.Code != http.StatusOK {
		t.Fatalf("replay = %d (body=%s), want 200", rec.Code, rec.Body)
	}
	in := replay.last
	if want := "api_key:" + key.APIKeyID.String(); in.Actor != want {
		t.Fatalf("actor = %q, want %q", in.Actor, want)
	}
	if replay.tenant != key.TenantContext() {
		t.Fatalf("tenant = %+v, want the API key's %+v", replay.tenant, key.TenantContext())
	}
	if in.DryRun || in.Reason != "receiver fixed" || !in.AllowRevisionUpgrade || in.Limit != 25 ||
		in.RouteID == nil || *in.RouteID != routeID || in.CanonicalEventID == nil || *in.CanonicalEventID != eventID ||
		len(in.DLQIDs) != 1 || in.DLQIDs[0] != dlqID || in.From == nil || !in.From.Equal(from) || in.To == nil ||
		in.Cursor == nil || in.Cursor.ID != dlqID {
		t.Fatalf("replay input = %+v", in)
	}

	if rec := callAPI(t, opts, http.MethodPost, "/v1/dlq/replay", `{"dry_run":true,"reason":"check"}`); rec.Code != http.StatusOK {
		t.Fatalf("preview = %d (body=%s), want 200", rec.Code, rec.Body)
	}
	if in = replay.last; !in.DryRun || in.AllowRevisionUpgrade || in.Limit != 50 || in.DLQIDs != nil {
		t.Fatalf("preview input = %+v", in)
	}

	calls := replay.calls
	for body, want := range map[string]int{
		`{"reason":"receiver fixed"}`:                                                             422, // dry_run must be explicit
		`{"dry_run":false}`:                                                                       422,
		`{"dry_run":false,"reason":"x","actor":"someone else"}`:                                   422,
		`{"dry_run":false,"reason":"x","dlq_ids":[]}`:                                             422, // would select every entry
		`{"dry_run":false,"reason":"x","dlq_ids":["nope"]}`:                                       422,
		`{"dry_run":false,"reason":"x","limit":101}`:                                              422,
		`{"dry_run":false,"reason":"` + strings.Repeat("a", 513) + `"}`:                           422,
		`{"dry_run":false,"reason":"x","cursor":"not_valid!!!"}`:                                  400,
		`{"dry_run":true,"reason":"x","from":"2026-03-04T00:00:00Z","to":"2026-03-01T00:00:00Z"}`: 400,
	} {
		if rec := callAPI(t, opts, http.MethodPost, "/v1/dlq/replay", body); rec.Code != want {
			t.Fatalf("replay %s = %d (body=%s), want %d", body, rec.Code, rec.Body, want)
		}
	}
	if replay.calls != calls {
		t.Fatalf("invalid requests reached the replay service %d times", replay.calls-calls)
	}

	for _, err := range []error{delivery.ErrInvalidReplay, ledger.ErrInvalidCursor} {
		opts.Replay = &stubReplay{err: fmt.Errorf("%w: rejected", err)}
		if rec := callAPI(t, opts, http.MethodPost, "/v1/dlq/replay", `{"dry_run":true,"reason":"x"}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("%v = %d (body=%s), want 400", err, rec.Code, rec.Body)
		}
	}
}

func TestDeliveryOpenAPI(t *testing.T) {
	t.Parallel()

	raw, err := New(Options{}).OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			Version string `json:"version"`
		} `json:"info"`
		Paths map[string]map[string]struct {
			Description string                `json:"description"`
			Tags        []string              `json:"tags"`
			Security    []map[string][]string `json:"security"`
			Responses   map[string]any        `json:"responses"`
			Parameters  []struct {
				Name   string `json:"name"`
				Schema struct {
					Enum []string `json:"enum"`
				} `json:"schema"`
			} `json:"parameters"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Type any `json:"type"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("OpenAPI JSON invalid: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") || doc.Info.Version != "0.3.0" {
		t.Fatalf("openapi = %q, version = %q, want 3.1.x and 0.3.0", doc.OpenAPI, doc.Info.Version)
	}

	for _, want := range []struct{ method, path, tag, status string }{
		{"post", "/v1/routes", "routes", "201"},
		{"get", "/v1/routes", "routes", "200"},
		{"get", "/v1/routes/{id}", "routes", "200"},
		{"patch", "/v1/routes/{id}", "routes", "200"},
		{"post", "/v1/routes/{id}/status", "routes", "200"},
		{"post", "/v1/routes/{id}/rotate-secret", "routes", "200"},
		{"get", "/v1/routes/{id}/revisions", "routes", "200"},
		{"get", "/v1/deliveries", "deliveries", "200"},
		{"get", "/v1/deliveries/{id}", "deliveries", "200"},
		{"get", "/v1/deliveries/{id}/attempts", "deliveries", "200"},
		{"get", "/v1/dlq", "dlq", "200"},
		{"get", "/v1/dlq/{id}", "dlq", "200"},
		{"post", "/v1/dlq/replay", "dlq", "200"},
	} {
		op, ok := doc.Paths[want.path][want.method]
		if !ok || len(op.Tags) != 1 || op.Tags[0] != want.tag || op.Responses[want.status] == nil {
			t.Fatalf("%s %s = %+v, want tag %s and a %s response", want.method, want.path, op, want.tag, want.status)
		}
		if len(op.Security) != 1 || op.Security[0][bearerSecuritySchemeName] == nil {
			t.Fatalf("%s %s security = %v, want %s", want.method, want.path, op.Security, bearerSecuritySchemeName)
		}
	}

	for _, want := range []struct{ method, path, text string }{
		{"post", "/v1/routes", "must all match on a single ledger entry"},
		{"patch", "/v1/routes/{id}", "must all match on a single ledger entry"},
		{"post", "/v1/routes", "needs a key with the `payload` scope"},
		{"patch", "/v1/routes/{id}", "needs a key with the `payload` scope"},
		{"post", "/v1/routes/{id}/status", "A `disabled` route skips new events"},
		{"post", "/v1/dlq/replay", "only entries with `status: \"open\"` are selected"},
	} {
		if got := doc.Paths[want.path][want.method].Description; !strings.Contains(got, want.text) {
			t.Fatalf("%s %s description = %q, want it to contain %q", want.method, want.path, got, want.text)
		}
	}

	var dlqStatuses []string
	for _, param := range doc.Paths["/v1/dlq"]["get"].Parameters {
		if param.Name == "status" {
			dlqStatuses = param.Schema.Enum
		}
	}
	if !slices.Equal(dlqStatuses, []string{"open", "replayed"}) {
		t.Fatalf("dlq status enum = %v, want [open replayed]", dlqStatuses)
	}

	for _, name := range []string{"RouteRecord", "RouteRevisionRecord", "CreateRouteInputBody", "UpdateRouteBody"} {
		if got := doc.Components.Schemas[name].Properties["filter"].Type; got != "object" {
			t.Fatalf("%s.filter type = %v, want object", name, got)
		}
	}
}
