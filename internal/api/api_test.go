package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/logging"
)

type stubIngester struct {
	res ingest.Result
	err error
}

func (s stubIngester) Ingest(_ context.Context, _ uuid.UUID, _ http.Header, _ []byte) (ingest.Result, error) {
	return s.res, s.err
}

func TestHealthReadyAndOpenAPI(t *testing.T) {
	t.Parallel()

	srv := New(Options{
		Readiness: ReadinessCheckFunc(func(_ context.Context) error { return nil }),
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	req.Header.Set(RequestIDHeader, "req-health-1")
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get(RequestIDHeader) != "req-health-1" {
		t.Fatalf("GET /healthz = (%d, reqID=%q), want (200, req-health-1)", rec.Code, rec.Header().Get(RequestIDHeader))
	}

	reqReady := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
	recReady := httptest.NewRecorder()
	srv.Router.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusOK {
		t.Fatalf("GET /readyz = %d, want 200", recReady.Code)
	}

	unreadySrv := New(Options{
		Readiness: ReadinessCheckFunc(func(_ context.Context) error { return errors.New("db down") }),
	})
	recUnready := httptest.NewRecorder()
	unreadySrv.Router.ServeHTTP(recUnready, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	if recUnready.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz (unready) = %d, want 503", recUnready.Code)
	}

	spec, err := srv.OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(spec, &doc); err != nil {
		t.Fatalf("OpenAPI JSON invalid: %v", err)
	}
	if !strings.Contains(string(spec), "/v1/ingest/{source_id}") || !strings.Contains(string(spec), "/healthz") {
		t.Fatalf("OpenAPI spec missing expected endpoints")
	}
}

func TestIngestHandlerMappingAndPanicRecovery(t *testing.T) {
	t.Parallel()

	sourceID := uuid.Must(uuid.NewV7())
	rawID := uuid.Must(uuid.NewV7()).String()

	cases := []struct {
		name       string
		ingester   Ingester
		path       string
		body       string
		wantStatus int
		wantRetry  bool
	}{
		{name: "unconfigured", ingester: nil, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusServiceUnavailable},
		{name: "bad uuid", ingester: stubIngester{}, path: "/v1/ingest/not-a-uuid", body: `{}`, wantStatus: http.StatusBadRequest},
		{name: "oversized", ingester: stubIngester{}, path: "/v1/ingest/" + sourceID.String(), body: strings.Repeat("a", 128), wantStatus: http.StatusRequestEntityTooLarge},
		{name: "accepted", ingester: stubIngester{res: ingest.Result{Status: "accepted", SourceID: sourceID, ExternalEventID: "evt_1", RawEventID: rawID}}, path: "/v1/ingest/" + sourceID.String(), body: `{"id":"evt_1"}`, wantStatus: http.StatusAccepted},
		{name: "duplicate", ingester: stubIngester{res: ingest.Result{Duplicate: true, Status: "duplicate", SourceID: sourceID, ExternalEventID: "evt_1"}}, path: "/v1/ingest/" + sourceID.String(), body: `{"id":"evt_1"}`, wantStatus: http.StatusOK},
		{name: "not found", ingester: stubIngester{err: ingest.ErrSourceNotFound}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusNotFound},
		{name: "paused", ingester: stubIngester{err: ingest.ErrSourcePaused}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusServiceUnavailable, wantRetry: true},
		{name: "invalid sig", ingester: stubIngester{err: ingest.ErrInvalidSignature}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusUnauthorized},
		{name: "expired", ingester: stubIngester{err: ingest.ErrTimestampExpired}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusUnauthorized},
		{name: "invalid payload", ingester: stubIngester{err: ingest.ErrInvalidPayload}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusBadRequest},
		{name: "unsupported provider", ingester: stubIngester{err: ingest.ErrUnsupportedProvider}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusUnprocessableEntity},
		{name: "internal error", ingester: stubIngester{err: errors.New("boom")}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := New(Options{Ingester: tc.ingester, MaxIngestBodyBytes: 64})
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.path, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			srv.Router.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantRetry && rec.Header().Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header for paused source")
			}
		})
	}

	// Verify panic recovery logs panic_type/site without leaking raw panic string.
	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}
	srv := New(Options{Logger: logger})
	srv.Router.Get("/panic-test", func(_ http.ResponseWriter, _ *http.Request) {
		panic("secret_value_never_log")
	})
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/panic-test", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
	if strings.Contains(logBuf.String(), "secret_value_never_log") {
		t.Fatalf("panic recovery leaked panic value: %s", logBuf.String())
	}

	httpSrv := NewHTTPServer(":0", srv.Router, config.Defaults(), logger)
	if httpSrv.ReadHeaderTimeout <= 0 || httpSrv.ErrorLog == nil {
		t.Fatal("NewHTTPServer missing timeouts or structured ErrorLog")
	}
}
