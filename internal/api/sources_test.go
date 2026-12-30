package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/sources"
)

// sourceCall is what a request passed to the service.
type sourceCall struct {
	calls   int
	tenant  db.TenantContext
	id      uuid.UUID
	created sources.CreateSourceInput
	updated sources.UpdateSourceInput
	filter  sources.SourceFilter
	status  string
	secret  config.Secret
}

type stubSources struct {
	err error
	sourceCall
}

func stubSource() sources.SourceRecord {
	rotatedAt := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	return sources.SourceRecord{Name: "Billing", Config: ledger.JSONObject(`{"mapping":{}}`), SecretRotatedAt: &rotatedAt}
}

func (s *stubSources) called(tc db.TenantContext, id uuid.UUID) (sources.SourceRecord, error) {
	s.calls++
	s.tenant, s.id = tc, id
	return stubSource(), s.err
}

func (s *stubSources) CreateSource(_ context.Context, tc db.TenantContext, input sources.CreateSourceInput) (sources.SourceRecord, error) {
	s.created = input
	return s.called(tc, uuid.Nil)
}

func (s *stubSources) GetSource(_ context.Context, tc db.TenantContext, id uuid.UUID) (sources.SourceRecord, error) {
	return s.called(tc, id)
}

func (s *stubSources) ListSources(_ context.Context, tc db.TenantContext, filter sources.SourceFilter) (sources.SourcePage, error) {
	s.filter = filter
	source, err := s.called(tc, uuid.Nil)
	return sources.SourcePage{Data: []sources.SourceRecord{source}, NextCursor: "next", HasMore: true}, err
}

func (s *stubSources) UpdateSource(_ context.Context, tc db.TenantContext, id uuid.UUID, input sources.UpdateSourceInput) (sources.SourceRecord, error) {
	s.updated = input
	return s.called(tc, id)
}

func (s *stubSources) SetSourceStatus(_ context.Context, tc db.TenantContext, id uuid.UUID, status string) (sources.SourceRecord, error) {
	s.status = status
	return s.called(tc, id)
}

func (s *stubSources) RotateSourceSecret(_ context.Context, tc db.TenantContext, id uuid.UUID, secret config.Secret) (sources.SourceRecord, error) {
	s.secret = secret
	return s.called(tc, id)
}

func (s *stubSources) FinishSourceRotation(_ context.Context, tc db.TenantContext, id uuid.UUID) (sources.SourceRecord, error) {
	return s.called(tc, id)
}

const (
	sourceSecret     = "synthetic-source-secret"
	createSourceBody = `{"name":"Billing","provider":"custom_hmac","config":{"n":9007199254740993},"replay_window_seconds":600,"signing_secret":"` + sourceSecret + `"}`
)

func TestSourceOperations(t *testing.T) {
	t.Parallel()

	key := scopedKey("admin")
	id := uuid.Must(uuid.NewV7())
	path := "/v1/sources/" + id.String()
	cursor := ledger.Cursor{Time: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), ID: uuid.Must(uuid.NewV7())}
	name, status, window := "Billing EU", "paused", int32(60)
	// Above 2^53, a float64 round trip would change the number.
	cfg := json.RawMessage(`{"n":9007199254740993}`)

	for _, tc := range []struct {
		method, path, body string
		wantStatus         int
		want               sourceCall
	}{
		{
			http.MethodPost, "/v1/sources", createSourceBody, http.StatusCreated,
			sourceCall{created: sources.CreateSourceInput{Name: "Billing", Provider: "custom_hmac", Config: cfg, ReplayWindowSeconds: 600, SigningSecret: sourceSecret}},
		},
		{
			http.MethodPost, "/v1/sources", `{"name":"Billing","provider":"stripe","signing_secret":"` + sourceSecret + `"}`, http.StatusCreated,
			sourceCall{created: sources.CreateSourceInput{Name: "Billing", Provider: "stripe", ReplayWindowSeconds: 300, SigningSecret: sourceSecret}},
		},
		{
			http.MethodGet, "/v1/sources?name=Billing+EU&status=paused&limit=2&cursor=" + ledger.EncodeCursor(cursor.Time, cursor.ID), "", http.StatusOK,
			sourceCall{filter: sources.SourceFilter{Name: &name, Status: &status, Cursor: &cursor, Limit: 2}},
		},
		{http.MethodGet, "/v1/sources", "", http.StatusOK, sourceCall{filter: sources.SourceFilter{Limit: 50}}},
		{http.MethodGet, path, "", http.StatusOK, sourceCall{id: id}},
		{
			http.MethodPatch, path, `{"name":"Billing EU","config":{"n":9007199254740993},"replay_window_seconds":60}`, http.StatusOK,
			sourceCall{id: id, updated: sources.UpdateSourceInput{Name: &name, Config: &cfg, ReplayWindowSeconds: &window}},
		},
		{http.MethodPatch, path, `{"name":"Billing EU"}`, http.StatusOK, sourceCall{id: id, updated: sources.UpdateSourceInput{Name: &name}}},
		{http.MethodPost, path + "/status", `{"status":"paused"}`, http.StatusOK, sourceCall{id: id, status: "paused"}},
		{http.MethodPost, path + "/rotate-secret", `{"signing_secret":"` + sourceSecret + `"}`, http.StatusOK, sourceCall{id: id, secret: sourceSecret}},
		{http.MethodDelete, path + "/secondary-secret", "", http.StatusOK, sourceCall{id: id}},
	} {
		stub := &stubSources{}
		rec := callAPI(t, Options{Authenticator: stubAuthenticator{key: key}, Sources: stub}, tc.method, tc.path, tc.body)
		if rec.Code != tc.wantStatus || !strings.Contains(rec.Body.String(), `"name":"Billing"`) {
			t.Errorf("%s %s = %d (body=%s), want %d with the source", tc.method, tc.path, rec.Code, rec.Body, tc.wantStatus)
		}
		tc.want.calls, tc.want.tenant = 1, key.TenantContext()
		if !reflect.DeepEqual(stub.sourceCall, tc.want) {
			t.Errorf("%s %s passed %+v, want %+v", tc.method, tc.path, stub.sourceCall, tc.want)
		}
		if tc.path == path && tc.method == http.MethodGet {
			var fields map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
				t.Fatalf("source body is not JSON: %v", err)
			}
			delete(fields, "$schema")
			want := []string{
				"config", "created_at", "environment", "has_secondary_secret", "id", "ingest_path", "key_version", "name",
				"provider", "replay_window_seconds", "secret_rotated_at", "status", "tenant_id", "updated_at",
			}
			if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
				t.Errorf("source fields = %v, want %v", got, want)
			}
		}
		if strings.HasPrefix(tc.path, "/v1/sources?") && !strings.Contains(rec.Body.String(), `"next_cursor":"next","has_more":true`) {
			t.Errorf("list body = %s, want the cursor", rec.Body)
		}
	}

	if rec := callAPI(t, Options{Authenticator: stubAuthenticator{key: key}}, http.MethodGet, "/v1/sources", ""); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("list without a source service = %d, want 503", rec.Code)
	}
}

func TestSourceOperationErrors(t *testing.T) {
	t.Parallel()

	path := "/v1/sources/" + uuid.Must(uuid.NewV7()).String()
	for _, tc := range []struct {
		err      error
		want     int
		wantText string
	}{
		{fmt.Errorf("%w: name is blank", sources.ErrInvalidSource), http.StatusBadRequest, "name is blank"},
		{ledger.ErrInvalidCursor, http.StatusBadRequest, "cursor"},
		{sources.ErrSourceNotFound, http.StatusNotFound, "source not found"},
		{sources.ErrNameTaken, http.StatusConflict, "name"},
		{sources.ErrRotationInProgress, http.StatusConflict, "pause the source, finish the rotation, rotate to the secret it signs with now, finish again, then resume"},
		{sources.ErrReceiptsQueued, http.StatusConflict, "webhooks from this source are still being processed; pause the source, wait and try again"},
		{errors.New("private detail"), http.StatusInternalServerError, "failed to"},
	} {
		opts := Options{Authenticator: stubAuthenticator{key: scopedKey("admin")}, Sources: &stubSources{err: fmt.Errorf("wrapped: %w", tc.err)}}
		for _, call := range []struct{ method, path, body string }{
			{http.MethodPost, "/v1/sources", createSourceBody},
			{http.MethodGet, "/v1/sources", ""},
			{http.MethodGet, path, ""},
			{http.MethodPatch, path, `{"name":"Billing"}`},
			{http.MethodPost, path + "/status", `{"status":"active"}`},
			{http.MethodPost, path + "/rotate-secret", `{"signing_secret":"` + sourceSecret + `"}`},
			{http.MethodDelete, path + "/secondary-secret", ""},
		} {
			rec := callAPI(t, opts, call.method, call.path, call.body)
			if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.wantText) {
				t.Errorf("%s %s with %q = %d (body=%s), want %d containing %q", call.method, call.path, tc.err, rec.Code, rec.Body, tc.want, tc.wantText)
			}
			if strings.Contains(rec.Body.String(), "private detail") {
				t.Errorf("%s %s leaks the internal error: %s", call.method, call.path, rec.Body)
			}
		}
	}
}

func TestSourceRequestsAreValidatedWithoutEchoingTheSecret(t *testing.T) {
	t.Parallel()

	const digits = "4242424242424242"
	path := "/v1/sources/" + uuid.Must(uuid.NewV7()).String()
	for name, tc := range map[string]struct {
		method, path, body string
		want               int
	}{
		"no provider":           {http.MethodPost, "/v1/sources", `{"name":"b","signing_secret":"` + sourceSecret + `"}`, 422},
		"no secret":             {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe"}`, 422},
		"empty secret":          {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","signing_secret":""}`, 422},
		"long secret":           {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","signing_secret":"` + strings.Repeat(sourceSecret, 45) + `"}`, 422},
		"secret in a list":      {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","signing_secret":["` + sourceSecret + `"]}`, 422},
		"numeric secret":        {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","signing_secret":` + digits + `}`, 422},
		"unquoted secret":       {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","signing_secret":` + sourceSecret + `}`, 400},
		"broken escape":         {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","signing_secret":"\uWXYZ"}`, 400},
		"cut off":               {http.MethodPost, "/v1/sources", `{"name":"b","signing_secret":"` + sourceSecret, 400},
		"zero window":           {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","replay_window_seconds":0,"signing_secret":"` + sourceSecret + `"}`, 422},
		"config not an object":  {http.MethodPost, "/v1/sources", `{"name":"b","provider":"stripe","config":"x","signing_secret":"` + sourceSecret + `"}`, 422},
		"misspelled secret":     {http.MethodPost, path + "/rotate-secret", `{"secret":"` + sourceSecret + `"}`, 422},
		"long secret on rotate": {http.MethodPost, path + "/rotate-secret", `{"signing_secret":"` + strings.Repeat(sourceSecret, 45) + `"}`, 422},
		"secret in an update":   {http.MethodPatch, path, `{"name":"b","signing_secret":"` + sourceSecret + `"}`, 422},
		"empty update":          {http.MethodPatch, path, `{}`, 400},
		"null config":           {http.MethodPatch, path, `{"config":null}`, 400},
		"unknown status":        {http.MethodPost, path + "/status", `{"status":"deleted"}`, 422},
		"unknown status filter": {http.MethodGet, "/v1/sources?status=deleted", "", 422},
	} {
		var logs bytes.Buffer
		stub := &stubSources{}
		rec := callAPI(t, Options{
			Logger:        slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Authenticator: stubAuthenticator{key: scopedKey("admin")},
			Sources:       stub,
		}, tc.method, tc.path, tc.body)
		if rec.Code != tc.want || stub.calls != 0 {
			t.Errorf("%s = %d (body=%s) with %d service calls, want %d before the service", name, rec.Code, rec.Body, stub.calls, tc.want)
		}
		out := rec.Body.String() + logs.String()
		for _, part := range []string{sourceSecret, digits, "WXYZ", "'" + sourceSecret[:1] + "'"} { // a parser quotes the character it stopped at
			if strings.Contains(out, part) {
				t.Errorf("%s: %s from the request is repeated in %s", name, part, out)
			}
		}
	}
}

func TestSourceResponsesNeverContainTheSecret(t *testing.T) {
	t.Parallel()

	rotatePath := "/v1/sources/" + uuid.Must(uuid.NewV7()).String() + "/rotate-secret"
	for _, err := range []error{nil, sources.ErrInvalidSource, sources.ErrSourceNotFound, sources.ErrNameTaken, sources.ErrRotationInProgress, errors.New("private detail")} {
		var logs bytes.Buffer
		opts := Options{
			Logger:        slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Authenticator: stubAuthenticator{key: scopedKey("admin")},
			Sources:       &stubSources{err: err},
		}
		out := callAPI(t, opts, http.MethodPost, "/v1/sources", createSourceBody).Body.String() +
			callAPI(t, opts, http.MethodPost, rotatePath, `{"signing_secret":"`+sourceSecret+`"}`).Body.String() + logs.String()
		if strings.Contains(out, sourceSecret) || strings.Contains(out, "signing_secret") {
			t.Errorf("with error %v, the secret is in a response or log: %s", err, out)
		}
	}
}
