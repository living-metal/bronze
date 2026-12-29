package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
)

type stubAdapter struct {
	slug        string
	validateErr error
	normFn      func(input NormalizeInput) (NormalizationResult, error)
}

func (s stubAdapter) Provider() string                                       { return s.slug }
func (s stubAdapter) ValidateConfig(_ json.RawMessage) error                 { return s.validateErr }
func (s stubAdapter) VerifySignature(_ context.Context, _ VerifyInput) error { return nil }
func (s stubAdapter) ExtractEventID(_ context.Context, _ ExtractInput) (string, error) {
	return "evt_1", nil
}
func (s stubAdapter) ClassifyEvent(_ context.Context, _ ClassifyInput) (EventClassification, error) {
	return EventClassification{CanonicalType: domain.EventPaymentSucceeded, Financial: true}, nil
}
func (s stubAdapter) Normalize(_ context.Context, input NormalizeInput) (NormalizationResult, error) {
	return s.normFn(input)
}

func TestRegistryLifecycleAndValidation(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	if err := reg.Register(stubAdapter{slug: "zeta"}); err != nil {
		t.Fatalf("Register(zeta) error = %v", err)
	}
	if err := reg.Register(stubAdapter{slug: "alpha"}); err != nil {
		t.Fatalf("Register(alpha) error = %v", err)
	}
	if err := reg.Register(stubAdapter{slug: "alpha"}); !errors.Is(err, ErrDuplicateProvider) {
		t.Fatalf("duplicate Register err = %v, want ErrDuplicateProvider", err)
	}
	if err := reg.Register(stubAdapter{slug: "Invalid!"}); !errors.Is(err, ErrInvalidProviderSlug) {
		t.Fatalf("invalid slug err = %v, want ErrInvalidProviderSlug", err)
	}
	for _, slug := range []string{"alpha", "zeta"} {
		if got, err := reg.Get(slug); err != nil || got.Provider() != slug {
			t.Fatalf("Get(%s) = (%v, %v)", slug, got, err)
		}
	}
	if _, err := reg.Get("missing"); !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("Get(missing) err = %v, want ErrUnknownProvider", err)
	}
	if err := reg.ValidateSource("alpha", nil); err != nil {
		t.Fatalf("ValidateSource(empty) error = %v", err)
	}
	if err := reg.ValidateSource("alpha", json.RawMessage(`[]`)); !errors.Is(err, ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSource(array) err = %v, want ErrInvalidSourceConfig", err)
	}
}

func TestRegistryNormalizeAndValidateGuards(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	rawID := uuid.Must(uuid.NewV7())

	baseInput := NormalizeInput{
		TenantID:          tenantID,
		Environment:       db.EnvSandbox,
		SourceID:          sourceID,
		RawEventID:        rawID,
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_017",
		ProviderEventType: "charge.succeeded",
		RawBody:           []byte(`{"id":"evt_017"}`),
	}

	makeValid := func() NormalizationResult {
		return NormalizationResult{
			Event: domain.CanonicalEvent{
				TenantID:          tenantID,
				Environment:       db.EnvSandbox,
				SourceID:          sourceID,
				RawEventID:        rawID,
				RawEventCreatedAt: now,
				Provider:          "synthetic",
				ProviderEventType: "charge.succeeded",
				ExternalEventID:   "evt_017",
				EventType:         domain.EventPaymentSucceeded,
				ExternalObjectID:  "ch_017",
				OccurredAt:        now,
				Data:              json.RawMessage(`{"amount_minor":2450,"currency":"USD"}`),
			},
			LedgerEntries: []domain.LedgerEntry{
				{
					TenantID:         tenantID,
					Environment:      db.EnvSandbox,
					SourceID:         sourceID,
					ExternalObjectID: "ch_017",
					EntryType:        domain.EntrySettlement,
					Direction:        domain.DirectionCredit,
					AmountMinor:      2450,
					Currency:         domain.CurrencyUSD,
					Status:           domain.StatusSettled,
					OccurredAt:       now,
				},
			},
		}
	}

	reg := NewRegistry()
	var nextRes NormalizationResult
	if err := reg.Register(stubAdapter{
		slug: "synthetic",
		normFn: func(_ NormalizeInput) (NormalizationResult, error) {
			return nextRes, nil
		},
	}); err != nil {
		t.Fatalf("Register(synthetic) error = %v", err)
	}

	nextRes = makeValid()
	got, err := reg.NormalizeAndValidate(t.Context(), "synthetic", baseInput)
	if err != nil {
		t.Fatalf("NormalizeAndValidate(valid) error = %v", err)
	}
	if got.Event.ExternalObjectID != "ch_017" || len(got.LedgerEntries) != 1 {
		t.Fatalf("unexpected result: %+v", got)
	}

	// Pre-populated canonical event ID must be rejected.
	nextRes = makeValid()
	nextRes.Event.ID = uuid.Must(uuid.NewV7())
	if _, err := reg.NormalizeAndValidate(t.Context(), "synthetic", baseInput); !errors.Is(err, domain.ErrInvalidCanonicalEvent) {
		t.Fatalf("pre-populated event ID err = %v, want ErrInvalidCanonicalEvent", err)
	}

	// Cross-tenant entry leakage must be rejected.
	nextRes = makeValid()
	nextRes.LedgerEntries[0].TenantID = uuid.Must(uuid.NewV7())
	if _, err := reg.NormalizeAndValidate(t.Context(), "synthetic", baseInput); !errors.Is(err, domain.ErrInvalidLedgerEntry) {
		t.Fatalf("mismatched entry tenant err = %v, want ErrInvalidLedgerEntry", err)
	}

	// Verify LogValue redaction on adapter input/result structs.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("redaction",
		slog.Any("verify", VerifyInput{
			Headers:       http.Header{"Stripe-Signature": {"secret_sig_value"}},
			RawBody:       []byte(`{"card":"secret_body_value"}`),
			PrimarySecret: []byte("secret_primary_key"),
		}),
		slog.Any("extract", ExtractInput{RawBody: []byte("secret_extract_body")}),
		slog.Any("classify", ClassifyInput{RawBody: []byte("secret_classify_body")}),
		slog.Any("normalize", NormalizeInput{RawBody: []byte("secret_norm_body")}),
		slog.Any("result", makeValid()),
	)
	logged := logBuf.String()
	for _, secret := range []string{"secret_sig_value", "secret_body_value", "secret_primary_key", "secret_extract_body", "secret_classify_body", "secret_norm_body"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("adapter LogValue leaked %q: %s", secret, logged)
		}
	}
}
