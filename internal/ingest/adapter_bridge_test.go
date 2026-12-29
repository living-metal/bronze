package ingest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
)

const providerSynthetic = "synthetic"

// syntheticAdapter is a third-party adapter whose event identity lives in "ref" and "kind".
// Unimplemented ProviderAdapter methods panic through the nil embedded interface.
type syntheticAdapter struct{ adapter.ProviderAdapter }

func (syntheticAdapter) Provider() string { return providerSynthetic }

func syntheticSignature(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (syntheticAdapter) VerifySignature(_ context.Context, in adapter.VerifyInput) error {
	if string(in.SourceConfig) != `{"region":"eu"}` || in.ReplayWindow != 300*time.Second || in.Now.IsZero() {
		return errors.New("verify input not forwarded")
	}
	if !hmac.Equal([]byte(in.Headers.Get("X-Synthetic-Sig")), []byte(syntheticSignature(in.PrimarySecret, in.RawBody))) {
		return adapter.ErrInvalidSignature
	}
	return nil
}

func (syntheticAdapter) ExtractEventID(_ context.Context, in adapter.ExtractInput) (string, error) {
	var body struct{ Ref string }
	err := json.Unmarshal(in.RawBody, &body)
	return body.Ref, err
}

func (syntheticAdapter) ClassifyEvent(_ context.Context, in adapter.ClassifyInput) (adapter.EventClassification, error) {
	var body struct{ Kind string }
	err := json.Unmarshal(in.RawBody, &body)
	return adapter.EventClassification{ProviderEventType: body.Kind}, err
}

type recordingStore struct{ persisted []PersistParams }

func (s *recordingStore) PersistWebhook(_ context.Context, params PersistParams) (PersistResult, error) {
	s.persisted = append(s.persisted, params)
	return PersistResult{RawEventID: uuid.Must(uuid.NewV7())}, nil
}

func newRegistryTestService(t *testing.T, provider string, secret []byte, reg *adapter.Registry) (*Service, *recordingStore) {
	t.Helper()
	cfg := `{}`
	if provider == providerSynthetic {
		cfg = `{"region":"eu"}`
	}
	return newConfiguredTestService(t, provider, cfg, secret, reg)
}

func newConfiguredTestService(t *testing.T, provider, cfg string, secret []byte, reg *adapter.Registry) (*Service, *recordingStore) {
	t.Helper()

	kr, err := crypto.NewKeyring(1, map[int32][]byte{1: make([]byte, crypto.KeySize)})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	tenantID := uuid.Must(uuid.NewV7())
	resolver := func(_ context.Context, id uuid.UUID) (db.SourceContext, error) {
		ct, version, encErr := kr.Encrypt(secret, crypto.SourceSecretAAD(tenantID, string(db.EnvSandbox), id, 1))
		return db.SourceContext{
			SourceID:                id,
			TenantID:                tenantID,
			Environment:             db.EnvSandbox,
			Provider:                provider,
			Status:                  "active",
			SigningSecretCiphertext: ct,
			KeyVersion:              version,
			ReplayWindowSeconds:     300,
			Config:                  []byte(cfg),
		}, encErr
	}
	cache, err := NewSourceCache(resolver, kr, SourceCacheOptions{Registry: reg})
	if err != nil {
		t.Fatalf("NewSourceCache() error = %v", err)
	}
	store := &recordingStore{}
	svc, err := NewService(cache, store, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return svc, store
}

func TestNewBuiltinRegistry(t *testing.T) {
	t.Parallel()

	reg, err := NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}
	for _, provider := range []string{ProviderStripe, ProviderCustomHMAC} {
		if _, getErr := reg.Get(provider); getErr != nil {
			t.Errorf("Get(%q) error = %v", provider, getErr)
		}
	}
}

func TestServiceIngestThirdPartyAdapter(t *testing.T) {
	t.Parallel()

	reg, err := NewBuiltinRegistry()
	if err != nil {
		t.Fatalf("NewBuiltinRegistry() error = %v", err)
	}
	if regErr := reg.Register(syntheticAdapter{}); regErr != nil {
		t.Fatalf("Register(synthetic) error = %v", regErr)
	}
	secret := []byte("synthetic_third_party_secret")
	sign := func(body string) http.Header {
		h := http.Header{}
		h.Set("X-Synthetic-Sig", syntheticSignature(secret, []byte(body)))
		return h
	}

	const validBody = `{"ref":"syn_017","kind":"sale.settled"}`
	svc, store := newRegistryTestService(t, providerSynthetic, secret, reg)
	res, err := svc.Ingest(t.Context(), uuid.Must(uuid.NewV7()), sign(validBody), []byte(validBody))
	if err != nil || res.Status != "accepted" || res.ExternalEventID != "syn_017" {
		t.Fatalf("Ingest(synthetic) = (%+v, %v), want accepted syn_017", res, err)
	}
	if len(store.persisted) != 1 {
		t.Fatalf("persisted %d webhooks, want 1", len(store.persisted))
	}
	got := store.persisted[0]
	if got.Provider != providerSynthetic || got.ExternalEventID != "syn_017" || got.ProviderEventType != "sale.settled" || string(got.RawBody) != validBody {
		t.Fatalf("unexpected persisted params: provider=%q id=%q type=%q", got.Provider, got.ExternalEventID, got.ProviderEventType)
	}

	for _, tc := range []struct {
		name, body string
		headers    http.Header
		want       error
	}{
		{name: "forged signature", body: validBody, headers: sign("other"), want: ErrInvalidSignature},
		{name: "missing id", body: `{"kind":"sale.settled"}`, want: ErrInvalidPayload},
		{name: "control character in id", body: `{"ref":"syn\u0000"}`, want: ErrInvalidPayload},
		{name: "control character in type", body: `{"ref":"syn_1","kind":"a\u0000"}`, want: ErrInvalidPayload},
		{name: "duplicate key", body: `{"ref":"syn_1","ref":"syn_2"}`, want: ErrInvalidPayload},
		{name: "lone surrogate", body: `{"ref":"syn_\uD800"}`, want: ErrInvalidPayload},
		{name: "not an object", body: `[]`, want: ErrInvalidPayload},
	} {
		badSvc, badStore := newRegistryTestService(t, providerSynthetic, secret, reg)
		headers := tc.headers
		if headers == nil {
			headers = sign(tc.body)
		}
		if _, badErr := badSvc.Ingest(t.Context(), uuid.Must(uuid.NewV7()), headers, []byte(tc.body)); !errors.Is(badErr, tc.want) {
			t.Errorf("%s: Ingest() err = %v, want %v", tc.name, badErr, tc.want)
		}
		if len(badStore.persisted) != 0 {
			t.Errorf("%s: rejected webhook was persisted", tc.name)
		}
	}
}

func TestServiceIngestUnregisteredProvider(t *testing.T) {
	t.Parallel()

	secret := []byte("synthetic_unregistered_secret")
	body := []byte(`{"id":"evt_1","type":"charge.succeeded"}`)
	headers := http.Header{}
	headers.Set("Stripe-Signature", ComputeStripeSignatureHeader(secret, time.Now(), body))

	for _, tc := range []struct {
		name, provider string
		reg            *adapter.Registry
		want           error
	}{
		{name: "third-party with default registry", provider: providerSynthetic, want: ErrUnsupportedProvider},
		{name: "built-in missing from registry", provider: ProviderStripe, reg: adapter.NewRegistry(), want: ErrUnsupportedProvider},
		{name: "built-in with default registry", provider: ProviderStripe},
	} {
		svc, _ := newRegistryTestService(t, tc.provider, secret, tc.reg)
		if _, err := svc.Ingest(t.Context(), uuid.Must(uuid.NewV7()), headers, body); !errors.Is(err, tc.want) {
			t.Errorf("%s: Ingest() err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// stubBuiltinAdapter replaces a built-in provider, records its calls and accepts input
// the real built-in adapter would reject.
type stubBuiltinAdapter struct {
	adapter.ProviderAdapter
	provider                           string
	calls                              []string
	verifyErr, extractErr, classifyErr error
}

func (a *stubBuiltinAdapter) Provider() string { return a.provider }

func (a *stubBuiltinAdapter) ValidateConfig(json.RawMessage) error {
	a.calls = append(a.calls, "ValidateConfig")
	return nil
}

func (a *stubBuiltinAdapter) VerifySignature(context.Context, adapter.VerifyInput) error {
	a.calls = append(a.calls, "VerifySignature")
	return a.verifyErr
}

func (a *stubBuiltinAdapter) ExtractEventID(context.Context, adapter.ExtractInput) (string, error) {
	a.calls = append(a.calls, "ExtractEventID")
	return "stub_evt", a.extractErr
}

func (a *stubBuiltinAdapter) ClassifyEvent(context.Context, adapter.ClassifyInput) (adapter.EventClassification, error) {
	a.calls = append(a.calls, "ClassifyEvent")
	return adapter.EventClassification{ProviderEventType: "stub.type"}, a.classifyErr
}

func TestServiceIngestDispatchesBuiltinProvidersThroughRegistry(t *testing.T) {
	t.Parallel()

	badConfig := fmt.Errorf("%w: stub", adapter.ErrInvalidSourceConfig)
	for _, provider := range []string{ProviderStripe, ProviderCustomHMAC} {
		ingestWith := func(stub *stubBuiltinAdapter, body string) (Result, []PersistParams, error) {
			stub.provider = provider
			reg := adapter.NewRegistry()
			if err := reg.Register(stub); err != nil {
				t.Fatalf("Register(%q) error = %v", provider, err)
			}
			// Both built-in adapters reject this config, so loading it also proves dispatch.
			svc, store := newConfiguredTestService(t, provider, `{"stub":true}`, []byte("stub_secret"), reg)
			res, err := svc.Ingest(t.Context(), uuid.Must(uuid.NewV7()), http.Header{}, []byte(body))
			return res, store.persisted, err
		}

		stub := &stubBuiltinAdapter{}
		res, persisted, err := ingestWith(stub, `{"ref":"x"}`)
		if err != nil || res.ExternalEventID != "stub_evt" || len(persisted) != 1 || persisted[0].ProviderEventType != "stub.type" {
			t.Errorf("%s: Ingest() = (%+v, %v), persisted %d, want stub identity", provider, res, err, len(persisted))
		}
		want := []string{"VerifySignature", "ExtractEventID", "ClassifyEvent"}
		if provider == ProviderCustomHMAC {
			want = append([]string{"ValidateConfig"}, want...)
		}
		if !slices.Equal(stub.calls, want) {
			t.Errorf("%s: adapter calls = %v, want %v", provider, stub.calls, want)
		}

		for _, tc := range []struct {
			name, body string
			stub       stubBuiltinAdapter
			want       error
		}{
			{name: "config error in verify", body: `{}`, stub: stubBuiltinAdapter{verifyErr: badConfig}, want: ErrInvalidSignature},
			{name: "config error in extract", body: `{}`, stub: stubBuiltinAdapter{extractErr: badConfig}, want: ErrInvalidPayload},
			{name: "config error in classify", body: `{}`, stub: stubBuiltinAdapter{classifyErr: badConfig}, want: ErrInvalidPayload},
			{name: "duplicate key", body: `{"a":{"b":1,"b":2}}`, want: ErrInvalidPayload},
			{name: "lone surrogate", body: `{"a":"\uD800"}`, want: ErrInvalidPayload},
		} {
			if _, persisted, err := ingestWith(&tc.stub, tc.body); !errors.Is(err, tc.want) || len(persisted) != 0 {
				t.Errorf("%s: %s: Ingest() err = %v, persisted %d, want %v", provider, tc.name, err, len(persisted), tc.want)
			}
		}
	}
}

func TestServiceIngestRejectsInvalidCustomHMACConfigAtLoad(t *testing.T) {
	t.Parallel()

	svc, store := newConfiguredTestService(t, ProviderCustomHMAC, `{"signature_algorithm":"md5"}`, []byte("synthetic_secret"), nil)
	_, err := svc.Ingest(t.Context(), uuid.Must(uuid.NewV7()), http.Header{}, []byte(`{"id":"evt_1"}`))
	if err == nil || errors.Is(err, ErrInvalidSignature) || errors.Is(err, ErrInvalidPayload) || len(store.persisted) != 0 {
		t.Fatalf("Ingest(invalid config) err = %v, want a source load error, not a client error", err)
	}
}
