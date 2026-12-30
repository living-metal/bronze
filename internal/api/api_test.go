package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

	reqUUID := uuid.Must(uuid.NewV7()).String()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	req.Header.Set(RequestIDHeader, reqUUID)
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get(RequestIDHeader) != reqUUID {
		t.Fatalf("GET /healthz = (%d, reqID=%q), want (200, %q)", rec.Code, rec.Header().Get(RequestIDHeader), reqUUID)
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
		wantRetry  string
	}{
		{name: "unconfigured", ingester: nil, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusServiceUnavailable},
		{name: "bad uuid", ingester: stubIngester{}, path: "/v1/ingest/not-a-uuid", body: `{}`, wantStatus: http.StatusBadRequest},
		{name: "oversized", ingester: stubIngester{}, path: "/v1/ingest/" + sourceID.String(), body: strings.Repeat("a", 128), wantStatus: http.StatusRequestEntityTooLarge},
		{name: "accepted", ingester: stubIngester{res: ingest.Result{Status: "accepted", SourceID: sourceID, ExternalEventID: "evt_1", RawEventID: rawID}}, path: "/v1/ingest/" + sourceID.String(), body: `{"id":"evt_1"}`, wantStatus: http.StatusAccepted},
		{name: "duplicate", ingester: stubIngester{res: ingest.Result{Duplicate: true, Status: "duplicate", SourceID: sourceID, ExternalEventID: "evt_1"}}, path: "/v1/ingest/" + sourceID.String(), body: `{"id":"evt_1"}`, wantStatus: http.StatusOK},
		{name: "not found", ingester: stubIngester{err: ingest.ErrSourceNotFound}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusNotFound},
		{name: "paused", ingester: stubIngester{err: ingest.ErrSourcePaused}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusServiceUnavailable, wantRetry: "60"},
		{name: "refresh throttled", ingester: stubIngester{err: ingest.ErrSourceRefreshThrottled}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusServiceUnavailable, wantRetry: "5"},
		{name: "refresh failed", ingester: stubIngester{err: ingest.ErrSourceRefreshFailed}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusServiceUnavailable, wantRetry: "5"},
		{name: "rate limited", ingester: stubIngester{err: &ingest.RateLimitError{RetryAfter: 1500 * time.Millisecond}}, path: "/v1/ingest/" + sourceID.String(), body: `{}`, wantStatus: http.StatusTooManyRequests, wantRetry: "2"},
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
			if got := rec.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Fatalf("Retry-After = %q, want %q", got, tc.wantRetry)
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

type blockingIngester struct {
	started chan struct{}
	release chan struct{}
}

func (b blockingIngester) Ingest(ctx context.Context, _ uuid.UUID, _ http.Header, _ []byte) (ingest.Result, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return ingest.Result{Status: "accepted"}, nil
	case <-ctx.Done():
		return ingest.Result{}, ctx.Err()
	}
}

type trackingReader struct {
	readCalled atomic.Bool
}

func (r *trackingReader) Read(_ []byte) (int, error) {
	r.readCalled.Store(true)
	return 0, io.EOF
}

func (r *trackingReader) Close() error { return nil }

func TestIngestBackpressureTimeoutAndLogSanitization(t *testing.T) {
	t.Parallel()

	sourceID := uuid.Must(uuid.NewV7())

	// 1. Concurrency limit rejects excess request with 503 Retry-After BEFORE reading body.
	blocker := blockingIngester{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	srv := New(Options{
		Ingester:            blocker,
		MaxIngestBodyBytes:  1024,
		MaxConcurrentIngest: 1,
		IngestTimeout:       2 * time.Second,
	})

	done1 := make(chan int, 1)
	go func() {
		req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+sourceID.String(), strings.NewReader(`{"id":"evt_1"}`))
		rec1 := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec1, req1)
		done1 <- rec1.Code
	}()
	<-blocker.started

	body2 := &trackingReader{}
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+sourceID.String(), body2)
	rec2 := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable || rec2.Header().Get("Retry-After") == "" {
		t.Fatalf("saturated ingest status=%d retry-after=%q, want 503 with Retry-After", rec2.Code, rec2.Header().Get("Retry-After"))
	}
	if body2.readCalled.Load() {
		t.Fatal("saturated ingest handler read request body before enforcing concurrency bound")
	}
	close(blocker.release)
	if code1 := <-done1; code1 != http.StatusAccepted {
		t.Fatalf("first ingest status = %d, want 202", code1)
	}

	// 2. Finite IngestTimeout maps stalled persistence to retryable 503 Retry-After.
	stalled := blockingIngester{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	timeoutSrv := New(Options{
		Ingester:            stalled,
		MaxIngestBodyBytes:  1024,
		MaxConcurrentIngest: 4,
		IngestTimeout:       40 * time.Millisecond,
	})
	recTimeout := httptest.NewRecorder()
	timeoutSrv.Router.ServeHTTP(recTimeout, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+sourceID.String(), strings.NewReader(`{"id":"evt_timeout"}`)))
	if recTimeout.Code != http.StatusServiceUnavailable || recTimeout.Header().Get("Retry-After") == "" {
		t.Fatalf("timed-out ingest status=%d retry-after=%q, want 503 with Retry-After", recTimeout.Code, recTimeout.Header().Get("Retry-After"))
	}

	// 3. Non-UUID X-Request-Id (e.g. API key) and raw unmatched paths are never logged.
	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}
	logSrv := New(Options{Logger: logger})
	const secretReqID = "brz_live_11111111_secret_token_never_log"
	const secretPath = "/unmatched/customer_email_alice_example_com"
	badReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, secretPath, nil)
	badReq.Header.Set(RequestIDHeader, secretReqID)
	badRec := httptest.NewRecorder()
	logSrv.Router.ServeHTTP(badRec, badReq)

	echoed := badRec.Header().Get(RequestIDHeader)
	if echoed == secretReqID {
		t.Fatal("non-UUID X-Request-Id was echoed back verbatim")
	}
	if _, parseErr := uuid.Parse(echoed); parseErr != nil {
		t.Fatalf("generated X-Request-Id %q is not a valid UUID: %v", echoed, parseErr)
	}
	logs := logBuf.String()
	if strings.Contains(logs, secretReqID) || strings.Contains(logs, "alice_example_com") {
		t.Fatalf("request logs leaked credential or raw path: %s", logs)
	}
	if !strings.Contains(logs, `"route":"\u003cunmatched\u003e"`) && !strings.Contains(logs, `"route":"<unmatched>"`) {
		t.Fatalf("expected unmatched route template in logs: %s", logs)
	}
}
