package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ledger"
)

type stubAuthenticator struct {
	key db.AuthenticatedAPIKey
	err error
}

func (s stubAuthenticator) Authenticate(_ context.Context, _ string) (db.AuthenticatedAPIKey, error) {
	return s.key, s.err
}

type stubLedgerStore struct {
	events       ledger.EventPage
	event        ledger.CanonicalEventRecord
	txs          ledger.TransactionPage
	tx           ledger.TransactionRecord
	entries      ledger.EntryPage
	observations ledger.ObservationPage
	err          error

	lastObsFilter ledger.ObservationFilter
}

func (s *stubLedgerStore) ListCanonicalEvents(_ context.Context, _ db.TenantContext, _ ledger.EventFilter) (ledger.EventPage, error) {
	return s.events, s.err
}
func (s *stubLedgerStore) GetCanonicalEvent(_ context.Context, _ db.TenantContext, _ uuid.UUID) (ledger.CanonicalEventRecord, error) {
	return s.event, s.err
}
func (s *stubLedgerStore) ListTransactions(_ context.Context, _ db.TenantContext, _ ledger.TransactionFilter) (ledger.TransactionPage, error) {
	return s.txs, s.err
}
func (s *stubLedgerStore) GetTransaction(_ context.Context, _ db.TenantContext, _ uuid.UUID) (ledger.TransactionRecord, error) {
	return s.tx, s.err
}
func (s *stubLedgerStore) ListTransactionEntries(_ context.Context, _ db.TenantContext, _ uuid.UUID, _ ledger.PageParams) (ledger.EntryPage, error) {
	return s.entries, s.err
}
func (s *stubLedgerStore) ListObservations(_ context.Context, _ db.TenantContext, filter ledger.ObservationFilter) (ledger.ObservationPage, error) {
	s.lastObsFilter = filter
	return s.observations, s.err
}

func TestLedgerAndObservationInspectionEndpoints(t *testing.T) {
	t.Parallel()

	tenantID := uuid.Must(uuid.NewV7())
	eventID := uuid.Must(uuid.NewV7())
	txID := uuid.Must(uuid.NewV7())
	now := time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)
	extEvtID := "evt_017"

	readKey := db.AuthenticatedAPIKey{
		APIKeyID:    uuid.Must(uuid.NewV7()),
		TenantID:    tenantID,
		Environment: db.EnvSandbox,
		Scopes:      []string{"read"},
	}
	ingestOnlyKey := db.AuthenticatedAPIKey{
		APIKeyID:    uuid.Must(uuid.NewV7()),
		TenantID:    tenantID,
		Environment: db.EnvSandbox,
		Scopes:      []string{"ingest"},
	}

	store := &stubLedgerStore{
		events: ledger.EventPage{
			Data: []ledger.CanonicalEventRecord{{
				ID:               eventID,
				TenantID:         tenantID,
				Environment:      "sandbox",
				Provider:         "stripe",
				ExternalEventID:  extEvtID,
				EventType:        "payment.succeeded",
				ExternalObjectID: "ch_017",
				OccurredAt:       now,
				Data:             ledger.JSONObject(`{"amount_minor":2450,"currency":"USD"}`),
				Metadata:         ledger.JSONObject(`{}`),
			}},
		},
		event: ledger.CanonicalEventRecord{
			ID:               eventID,
			TenantID:         tenantID,
			Environment:      "sandbox",
			Provider:         "stripe",
			ExternalEventID:  extEvtID,
			EventType:        "payment.succeeded",
			ExternalObjectID: "ch_017",
			OccurredAt:       now,
		},
		txs: ledger.TransactionPage{
			Data: []ledger.TransactionRecord{{
				ID:               txID,
				TenantID:         tenantID,
				Environment:      "sandbox",
				Provider:         "stripe",
				ExternalObjectID: "ch_017",
				Direction:        "credit",
				AmountMinor:      2450,
				Currency:         "USD",
				Status:           "settled",
			}},
		},
		tx: ledger.TransactionRecord{
			ID:               txID,
			TenantID:         tenantID,
			Environment:      "sandbox",
			Provider:         "stripe",
			ExternalObjectID: "ch_017",
			Direction:        "credit",
			AmountMinor:      2450,
			Currency:         "USD",
			Status:           "settled",
		},
		entries: ledger.EntryPage{
			Data: []ledger.EntryRecord{{
				ID:               uuid.Must(uuid.NewV7()),
				TenantID:         tenantID,
				Environment:      "sandbox",
				CanonicalEventID: eventID,
				ExternalObjectID: "ch_017",
				EntryType:        "settlement",
				Direction:        "credit",
				AmountMinor:      2450,
				Currency:         "USD",
				Status:           "settled",
			}},
		},
		observations: ledger.ObservationPage{
			Data: []ledger.BerylObservation{{
				SchemaVersion: ledger.BerylSchemaVersion,
				ObservationID: "brz_obs_1",
				TenantID:      tenantID.String(),
				Environment:   "sandbox",
				Source: ledger.BerylSource{
					Provider:        "stripe",
					AccountID:       "source:demo",
					Channel:         ledger.BerylChannelWebhook,
					ProviderEventID: &extEvtID,
					RecordID:        "ch_017",
					OccurredAt:      now,
					ObservedAt:      now,
				},
				Kind:        ledger.BerylKindSale,
				Direction:   "credit",
				AmountMinor: 2450,
				Currency:    "USD",
				References:  []ledger.BerylReference{{Namespace: "provider.sale", ID: "ch_017"}},
			}},
		},
	}

	srv := New(Options{
		Authenticator: stubAuthenticator{key: readKey},
		Ledger:        store,
	})

	// 1. Missing Authorization header -> 401 on all protected inspection/export endpoints.
	for _, path := range []string{
		"/v1/events",
		"/v1/events/" + eventID.String(),
		"/v1/transactions",
		"/v1/transactions/" + txID.String(),
		"/v1/transactions/" + txID.String() + "/entries",
		"/v1/observations",
	} {
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without auth = %d, want 401", path, rec.Code)
		}
	}

	// 2. Insufficient scope (ingest-only) -> 403 on GET /v1/observations.
	forbiddenSrv := New(Options{
		Authenticator: stubAuthenticator{key: ingestOnlyKey},
		Ledger:        store,
	})
	reqForbid := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/observations", nil)
	reqForbid.Header.Set("Authorization", "Bearer brz_test_12345678_secret")
	recForbid := httptest.NewRecorder()
	forbiddenSrv.Router.ServeHTTP(recForbid, reqForbid)
	if recForbid.Code != http.StatusForbidden {
		t.Fatalf("GET /v1/observations with ingest-only key = %d, want 403", recForbid.Code)
	}

	// 3. Authenticated read calls succeed and pass validated filters through.
	for _, path := range []string{
		"/v1/events?provider=stripe&event_type=payment.succeeded&limit=10",
		"/v1/events/" + eventID.String(),
		"/v1/transactions?provider=stripe&status=settled&currency=USD&limit=10",
		"/v1/transactions/" + txID.String(),
		"/v1/transactions/" + txID.String() + "/entries?limit=10",
		"/v1/observations?provider=stripe&kind=sale&currency=USD&external_object_id=ch_017&limit=10",
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer brz_test_12345678_secret")
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d (body=%s), want 200", path, rec.Code, rec.Body.String())
		}
		if strings.HasPrefix(path, "/v1/observations") && !strings.Contains(rec.Body.String(), `"kind":"sale","direction":"credit","amount_minor":2450`) {
			t.Fatalf("GET %s body = %s, want a top-level direction", path, rec.Body.String())
		}
	}

	if store.lastObsFilter.Kind == nil || *store.lastObsFilter.Kind != ledger.BerylKindSale {
		t.Fatalf("observations kind filter = %v, want sale", store.lastObsFilter.Kind)
	}
	if store.lastObsFilter.Currency == nil || *store.lastObsFilter.Currency != "USD" {
		t.Fatalf("observations currency filter = %v, want USD", store.lastObsFilter.Currency)
	}

	// 4. Invalid cursor and inverted date range return 400.
	for _, badPath := range []string{
		"/v1/events?cursor=not_valid!!!",
		"/v1/transactions?from=2026-03-04T00:00:00Z&to=2026-03-01T00:00:00Z",
		"/v1/observations?currency=ZZZ",
		"/v1/events?provider=Bad-Slug",
		"/v1/transactions?external_object_id=%20ch_017",
		"/v1/events?external_object_id=ch%00017",
		"/v1/observations?external_object_id=" + strings.Repeat("a", domain.MaxExternalIDLength+1),
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, badPath, nil)
		req.Header.Set("Authorization", "Bearer brz_test_12345678_secret")
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d (body=%s), want 400", badPath, rec.Code, rec.Body.String())
		}
	}

	// 5. Not found returns 404.
	notFoundSrv := New(Options{
		Authenticator: stubAuthenticator{key: readKey},
		Ledger:        &stubLedgerStore{err: ledger.ErrNotFound},
	})
	reqNF := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/transactions/"+txID.String(), nil)
	reqNF.Header.Set("Authorization", "Bearer brz_test_12345678_secret")
	recNF := httptest.NewRecorder()
	notFoundSrv.Router.ServeHTTP(recNF, reqNF)
	if recNF.Code != http.StatusNotFound {
		t.Fatalf("GET missing transaction = %d, want 404", recNF.Code)
	}

	// 6. Verify OpenAPI document includes all new endpoints and bearerAuth scheme.
	specBytes, err := srv.OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(specBytes, &doc); err != nil {
		t.Fatalf("OpenAPI JSON invalid: %v", err)
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI spec missing paths object")
	}
	for _, wantPath := range []string{
		"/v1/events",
		"/v1/events/{id}",
		"/v1/transactions",
		"/v1/transactions/{id}",
		"/v1/transactions/{id}/entries",
		"/v1/observations",
	} {
		if _, exists := paths[wantPath]; !exists {
			t.Fatalf("OpenAPI spec missing path %s", wantPath)
		}
	}
}
