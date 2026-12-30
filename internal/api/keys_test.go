package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ledger"
)

const stubAPIKey = "brz_test_12345678_synthetic-new-key"

type stubKeys struct {
	err error

	creator db.AuthenticatedAPIKey
	tenant  db.TenantContext
	created access.CreateKeyInput
	cursor  *ledger.Cursor
	limit   int
	revoked uuid.UUID
}

func stubKey() access.KeyRecord {
	return access.KeyRecord{Name: "On-call", KeyPrefix: "brz_test_17", Scopes: []string{"read"}}
}

func (s *stubKeys) CreateKey(_ context.Context, creator db.AuthenticatedAPIKey, input access.CreateKeyInput) (access.CreateKeyResult, error) {
	s.creator, s.created = creator, input
	return access.CreateKeyResult{Key: stubKey(), APIKey: stubAPIKey}, s.err
}

func (s *stubKeys) ListKeys(_ context.Context, tc db.TenantContext, cursor *ledger.Cursor, limit int) (access.KeyPage, error) {
	s.tenant, s.cursor, s.limit = tc, cursor, limit
	return access.KeyPage{Data: []access.KeyRecord{stubKey()}, NextCursor: "next", HasMore: true}, s.err
}

func (s *stubKeys) RevokeKey(_ context.Context, tc db.TenantContext, id uuid.UUID) (access.KeyRecord, error) {
	s.tenant, s.revoked = tc, id
	return stubKey(), s.err
}

const createKeyBody = `{"name":"On-call","scopes":["read","replay"],"expires_in_seconds":3600}`

func TestKeyOperations(t *testing.T) {
	t.Parallel()

	key := scopedKey("admin")
	keys := &stubKeys{}
	opts := Options{Authenticator: stubAuthenticator{key: key}, Keys: keys}

	rec := callAPI(t, opts, http.MethodPost, "/v1/api-keys", createKeyBody)
	if rec.Code != http.StatusCreated || strings.Count(rec.Body.String(), stubAPIKey) != 1 || !strings.Contains(rec.Body.String(), `"api_key":"`+stubAPIKey+`"`) {
		t.Errorf("create = %d (body=%s), want 201 with the key once", rec.Code, rec.Body)
	}
	want := access.CreateKeyInput{Name: "On-call", Scopes: []string{"read", "replay"}, ExpiresIn: time.Hour}
	if !reflect.DeepEqual(keys.created, want) || !reflect.DeepEqual(keys.creator, key) {
		t.Errorf("create passed %+v by %+v, want %+v by %+v", keys.created, keys.creator, want, key)
	}
	for _, body := range []string{`{"name":"On-call","scopes":["read"]}`, `{"name":"On-call","scopes":["read"],"expires_in_seconds":null}`} {
		keys.created = access.CreateKeyInput{ExpiresIn: time.Hour}
		rec = callAPI(t, opts, http.MethodPost, "/v1/api-keys", body)
		if rec.Code != http.StatusCreated || keys.created.ExpiresIn != 0 {
			t.Errorf("create with %s = %d, ExpiresIn = %s, want 201 and 0", body, rec.Code, keys.created.ExpiresIn)
		}
	}

	cursor := ledger.Cursor{Time: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), ID: uuid.Must(uuid.NewV7())}
	rec = callAPI(t, opts, http.MethodGet, "/v1/api-keys?limit=2&cursor="+ledger.EncodeCursor(cursor.Time, cursor.ID), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"key_prefix":"brz_test_17"`) || !strings.Contains(rec.Body.String(), `"next_cursor":"next","has_more":true`) {
		t.Errorf("list = %d (body=%s), want 200 with one key and a cursor", rec.Code, rec.Body)
	}
	for _, field := range []string{"salt", "hash", "last_used_at", "api_key"} {
		if strings.Contains(rec.Body.String(), field) {
			t.Errorf("list body contains %q: %s", field, rec.Body)
		}
	}
	if keys.tenant != key.TenantContext() || keys.cursor == nil || *keys.cursor != cursor || keys.limit != 2 {
		t.Errorf("list passed (%+v, %+v, %d)", keys.tenant, keys.cursor, keys.limit)
	}

	id := uuid.Must(uuid.NewV7())
	keys.tenant = db.TenantContext{}
	rec = callAPI(t, opts, http.MethodPost, "/v1/api-keys/"+id.String()+"/revoke", "")
	if rec.Code != http.StatusOK || keys.revoked != id || keys.tenant != key.TenantContext() {
		t.Errorf("revoke = %d (body=%s), passed (%+v, %s)", rec.Code, rec.Body, keys.tenant, keys.revoked)
	}
}

func TestKeyOperationErrors(t *testing.T) {
	t.Parallel()

	revokePath := "/v1/api-keys/" + uuid.Must(uuid.NewV7()).String() + "/revoke"
	for _, tc := range []struct {
		err      error
		want     int
		wantText string
	}{
		{fmt.Errorf("%w: name is blank", access.ErrInvalidKey), http.StatusBadRequest, "name is blank"},
		{fmt.Errorf("%w %q", access.ErrScopeNotHeld, "payload"), http.StatusForbidden, `\"payload\"`},
		{access.ErrCreatorInactive, http.StatusUnauthorized, "expired"},
		{access.ErrKeyNotFound, http.StatusNotFound, "api key not found"},
		{ledger.ErrInvalidCursor, http.StatusBadRequest, "cursor"},
		{errors.New("private detail"), http.StatusInternalServerError, "failed to"},
	} {
		var logs bytes.Buffer
		opts := Options{
			Logger:        slog.New(slog.NewJSONHandler(&logs, nil)),
			Authenticator: stubAuthenticator{key: scopedKey("admin")},
			Keys:          &stubKeys{err: fmt.Errorf("wrapped: %w", tc.err)},
		}
		for _, call := range []struct{ method, path, body string }{
			{http.MethodPost, "/v1/api-keys", createKeyBody},
			{http.MethodGet, "/v1/api-keys", ""},
			{http.MethodPost, revokePath, ""},
		} {
			rec := callAPI(t, opts, call.method, call.path, call.body)
			if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.wantText) {
				t.Errorf("%s %s with %q = %d (body=%s), want %d containing %s", call.method, call.path, tc.err, rec.Code, rec.Body, tc.want, tc.wantText)
			}
			if strings.Contains(rec.Body.String(), "private detail") || strings.Contains(rec.Body.String(), stubAPIKey) {
				t.Errorf("%s %s with %q leaks: %s", call.method, call.path, tc.err, rec.Body)
			}
		}
		if got, want := strings.Count(logs.String(), `"msg":"api operation failed"`), 3; tc.want == http.StatusInternalServerError && got != want {
			t.Errorf("%d of %d failures are logged as a failed api operation: %s", got, want, logs.String())
		}
	}
}

func TestKeyRequestsAreValidated(t *testing.T) {
	t.Parallel()

	const pastedKey = "brz_test_17_synthetic-created-key"
	for name, tc := range map[string]struct{ path, body string }{
		"no scopes":             {"/v1/api-keys", `{"name":"k","scopes":[]}`},
		"repeated scope":        {"/v1/api-keys", `{"name":"k","scopes":["read","read"]}`},
		"key as scope":          {"/v1/api-keys", `{"name":"k","scopes":["` + pastedKey + `"]}`},
		"no name":               {"/v1/api-keys", `{"scopes":["read"]}`},
		"zero expiry":           {"/v1/api-keys", `{"name":"k","scopes":["read"],"expires_in_seconds":0}`}, // must not mean never
		"expiry under a minute": {"/v1/api-keys", `{"name":"k","scopes":["read"],"expires_in_seconds":59}`},
		"expiry over ten years": {"/v1/api-keys", `{"name":"k","scopes":["read"],"expires_in_seconds":315360001}`},
		"misspelled expiry":     {"/v1/api-keys", `{"name":"k","scopes":["read"],"expires_in":3600}`},
		"key as id":             {"/v1/api-keys/" + pastedKey + "/revoke", ""},
	} {
		var logs bytes.Buffer
		keys := &stubKeys{}
		rec := callAPI(t, Options{
			Logger:        slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			Authenticator: stubAuthenticator{key: scopedKey("admin")},
			Keys:          keys,
		}, http.MethodPost, tc.path, tc.body)
		if rec.Code != http.StatusUnprocessableEntity || keys.created.Name != "" || keys.revoked != uuid.Nil {
			t.Errorf("%s = %d (body=%s), want 422 before the service is called", name, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String()+logs.String(), pastedKey) {
			t.Errorf("%s: the key is repeated in %s%s", name, rec.Body, logs.String())
		}
	}
}
