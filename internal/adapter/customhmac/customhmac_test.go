package customhmac

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
)

func TestJSONPathParseAndEvaluate(t *testing.T) {
	t.Parallel()

	p, err := ParseJSONPath(`$.events[0]['money.amount'].minor`)
	if err != nil {
		t.Fatalf("ParseJSONPath() error = %v", err)
	}
	doc := map[string]any{
		"events": []any{
			map[string]any{
				"money.amount": map[string]any{
					"minor": json.Number("2450"),
				},
			},
		},
	}
	val, found := p.Evaluate(doc)
	if !found || val != json.Number("2450") {
		t.Fatalf("Evaluate() = (%v, %t), want (2450, true)", val, found)
	}

	for _, bad := range []string{
		"",
		"$",
		"data.id",
		"$..id",
		"$.items[*]",
		"$[0].id",
		"$.items[01]",
		"$.items[-1]",
		"$.items[9999]",
		"$.a['unclosed",
		"$.a.",
		" $.id",
	} {
		if _, parseErr := ParseJSONPath(bad); parseErr == nil {
			t.Fatalf("ParseJSONPath(%q) succeeded, want error", bad)
		}
	}
}

func TestCustomHMACSignatureVariants(t *testing.T) {
	t.Parallel()

	a := New()
	now := time.Unix(1772359201, 0).UTC()
	primary := []byte("synthetic_custom_primary_secret")
	secondary := []byte("synthetic_custom_secondary_secret")
	body := []byte(`{"meta":{"event_id":"evt_017"},"tx":{"id":"ch_017","amount":2450}}`)

	// SHA-512 + Base64 + explicit prefix + custom separator + secondary key rotation
	rawCfg := json.RawMessage(`{
		"signature_header": "X-Partner-Sig",
		"signature_algorithm": "sha512",
		"signature_encoding": "base64",
		"signature_prefix": "v2:",
		"timestamp_header": "X-Partner-Ts",
		"timestamp_separator": "|",
		"replay_window_seconds": 120
	}`)
	cfg, err := ParseAndValidateConfig(rawCfg)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig() error = %v", err)
	}
	ts := now.Format(time.RFC3339)
	sig, err := ComputeSignature(cfg, secondary, ts, body)
	if err != nil {
		t.Fatalf("ComputeSignature() error = %v", err)
	}
	hdr := http.Header{
		"X-Partner-Sig": []string{sig},
		"X-Partner-Ts":  []string{ts},
	}
	if verifyErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:         hdr,
		RawBody:         body,
		PrimarySecret:   primary,
		SecondarySecret: secondary,
		ReplayWindow:    5 * time.Minute,
		SourceConfig:    rawCfg,
		Now:             now,
	}); verifyErr != nil {
		t.Fatalf("VerifySignature(sha512/base64/secondary) error = %v", verifyErr)
	}

	// Custom replay_window_seconds (120s) overrides source default (5m)
	expiredTS := now.Add(-3 * time.Minute).Format(time.RFC3339)
	expiredSig, sigErr := ComputeSignature(cfg, primary, expiredTS, body)
	if sigErr != nil {
		t.Fatalf("ComputeSignature(expired) error = %v", sigErr)
	}
	if verifyErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       http.Header{"X-Partner-Sig": []string{expiredSig}, "X-Partner-Ts": []string{expiredTS}},
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		SourceConfig:  rawCfg,
		Now:           now,
	}); !errors.Is(verifyErr, adapter.ErrTimestampExpired) {
		t.Fatalf("VerifySignature(expired custom window) = %v, want ErrTimestampExpired", verifyErr)
	}

	// Timestamp disabled (body-only HMAC)
	noTSCfgRaw := json.RawMessage(`{"signature_header":"X-Body-Sig","timestamp_header":""}`)
	noTSCfg, err := ParseAndValidateConfig(noTSCfgRaw)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig(noTS) error = %v", err)
	}
	noTSSig, sigErr := ComputeSignature(noTSCfg, primary, "", body)
	if sigErr != nil {
		t.Fatalf("ComputeSignature(noTS) error = %v", sigErr)
	}
	if verifyErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       http.Header{"X-Body-Sig": []string{noTSSig}},
		RawBody:       body,
		PrimarySecret: primary,
		SourceConfig:  noTSCfgRaw,
		Now:           now,
	}); verifyErr != nil {
		t.Fatalf("VerifySignature(noTS) error = %v", verifyErr)
	}

	// Reject reserved audit header collision
	if _, cfgErr := ParseAndValidateConfig([]byte(`{"signature_header":"User-Agent"}`)); cfgErr == nil {
		t.Fatal("expected collision with reserved audit header to fail")
	}
}

func TestCustomHMACDeclarativeJSONPathNormalization(t *testing.T) {
	t.Parallel()

	reg := adapter.NewRegistry()
	if err := reg.Register(New()); err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	cfg := json.RawMessage(`{
		"mapping": {
			"external_event_id": "$.envelope.event_id",
			"event_type": "$.envelope.kind",
			"external_object_id": "$.payload.sale_id",
			"occurred_at": "$.envelope.at",
			"amount_minor": "$.payload.cents",
			"currency": "$.payload.ccy",
			"direction": "$.payload.flow",
			"status": "$.payload.state",
			"event_type_map": {
				"SALE_SETTLED": "payment.succeeded",
				"REFUND_SETTLED": "refund.succeeded",
				"PING": "event.unclassified"
			},
			"direction_map": {
				"IN": "credit",
				"OUT": "debit"
			},
			"status_map": {
				"BOOKED": "settled"
			},
			"non_financial_event_types": ["PING"]
		}
	}`)
	if err := reg.ValidateSource(adapter.ProviderCustomHMAC, cfg); err != nil {
		t.Fatalf("ValidateSource(valid mapping) error = %v", err)
	}

	body := []byte(`{
		"envelope": {
			"event_id": "evt_017",
			"kind": "SALE_SETTLED",
			"at": "2026-03-01T10:00:01Z"
		},
		"payload": {
			"sale_id": "ch_017",
			"cents": 2450,
			"ccy": "usd",
			"flow": "IN",
			"state": "BOOKED"
		}
	}`)

	now := time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)
	res, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_017",
		ProviderEventType: "SALE_SETTLED",
		RawBody:           body,
		SourceConfig:      cfg,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate() error = %v", err)
	}
	if res.Event.EventType != domain.EventPaymentSucceeded || res.Event.ExternalObjectID != "ch_017" {
		t.Fatalf("unexpected canonical event: %+v", res.Event)
	}
	if len(res.LedgerEntries) != 1 {
		t.Fatalf("len(LedgerEntries) = %d, want 1", len(res.LedgerEntries))
	}
	entry := res.LedgerEntries[0]
	if entry.AmountMinor != 2450 || entry.Currency != domain.CurrencyUSD || entry.Direction != domain.DirectionCredit || entry.Status != domain.StatusSettled || entry.EntryType != domain.EntrySettlement {
		t.Fatalf("unexpected ledger entry: %+v", entry)
	}

	// A returned payment is money going out, even when the partner keeps the sale's direction.
	returned, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_018",
		ProviderEventType: "payment.returned",
		RawBody:           []byte(`{"envelope":{"event_id":"evt_018","kind":"payment.returned","at":"2026-03-02T10:00:01Z"},"payload":{"sale_id":"ch_017","cents":2450,"ccy":"USD","flow":"IN","state":"reversed"}}`),
		SourceConfig:      cfg,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate(payment.returned) error = %v", err)
	}
	if e := returned.LedgerEntries[0]; e.EntryType != domain.EntrySettlement || e.Status != domain.StatusReversed || e.Direction != domain.DirectionDebit {
		t.Fatalf("unexpected returned payment entry: %+v", e)
	}
	var returnedData map[string]any
	if uErr := json.Unmarshal(returned.Event.Data, &returnedData); uErr != nil {
		t.Fatalf("unmarshal returned payment data: %v", uErr)
	}
	if returnedData["direction"] != "debit" || returnedData["provider_direction"] != "IN" {
		t.Fatalf("returned payment data = %s, want direction debit and provider_direction IN", returned.Event.Data)
	}

	// Non-financial event emits canonical event with 0 ledger entries.
	pingBody := []byte(`{"envelope":{"event_id":"evt_ping_1","kind":"PING","at":1772359201},"payload":{}}`)
	pingRes, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_ping_1",
		ProviderEventType: "PING",
		RawBody:           pingBody,
		SourceConfig:      cfg,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate(PING) error = %v", err)
	}
	if len(pingRes.LedgerEntries) != 0 || pingRes.Event.EventType != domain.EventUnclassified {
		t.Fatalf("unexpected PING result: %+v", pingRes)
	}

	// Fractional amount_minor is strictly rejected as ErrUnparseablePayload (dec.UseNumber()).
	floatBody := []byte(`{"envelope":{"event_id":"evt_float","kind":"SALE_SETTLED","at":"2026-03-01T10:00:01Z"},"payload":{"sale_id":"ch_017","cents":24.50,"ccy":"USD","flow":"IN","state":"BOOKED"}}`)
	if _, floatErr := reg.NormalizeAndValidate(t.Context(), adapter.ProviderCustomHMAC, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		ExternalEventID:   "evt_float",
		ProviderEventType: "SALE_SETTLED",
		RawBody:           floatBody,
		SourceConfig:      cfg,
	}); !errors.Is(floatErr, adapter.ErrUnparseablePayload) {
		t.Fatalf("fractional amount err = %v, want ErrUnparseablePayload", floatErr)
	}

	// Large >2^53 numeric external_event_id preserved without float64 loss.
	snowflakeBody := []byte(`{"envelope":{"event_id":9007199254740993,"kind":"PING"},"payload":{}}`)
	meta, err := ExtractEventMetadata(http.Header{"X-Webhook-Event-Id": {"spoofed"}}, snowflakeBody, cfg)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(snowflake) error = %v", err)
	}
	if meta.ExternalEventID != "9007199254740993" || meta.ProviderEventType != "PING" {
		t.Fatalf("unexpected snowflake meta: %+v", meta)
	}
}

func TestExtractEventMetadataRejectsAmbiguousKeys(t *testing.T) {
	t.Parallel()

	const (
		noMapping = `{}`
		typeOnly  = `{"mapping":{"event_type":"$.meta.kind"}}`
		idOnly    = `{"mapping":{"external_event_id":"$.meta.id"}}`
		both      = `{"mapping":{"external_event_id":"$.meta.id","event_type":"$.meta.kind"}}`
	)
	for _, tc := range []struct {
		name, cfg, body string
		wantErr         bool
	}{
		{name: "no mapping", cfg: noMapping, body: `{"id":"evt_1","type":"PING"}`},
		{name: "no mapping, ID", cfg: noMapping, body: `{"id":"evt_1","ID":"evt_2"}`, wantErr: true},
		{name: "no mapping, Type", cfg: noMapping, body: `{"id":"evt_1","type":"PING","Type":"PONG"}`, wantErr: true},
		{name: "type mapped, ID still rejected", cfg: typeOnly, body: `{"id":"evt_1","ID":"evt_2","meta":{"kind":"PING"}}`, wantErr: true},
		{name: "type mapped, Type ignored", cfg: typeOnly, body: `{"id":"evt_1","Type":"x","meta":{"kind":"PING"}}`},
		{name: "id mapped, TYPE still rejected", cfg: idOnly, body: `{"type":"PING","TYPE":"x","meta":{"id":"evt_1"}}`, wantErr: true},
		{name: "id mapped, ID ignored", cfg: idOnly, body: `{"type":"PING","ID":"x","meta":{"id":"evt_1"}}`},
		{name: "both mapped", cfg: both, body: `{"ID":"x","TYPE":"y","meta":{"id":"evt_1","kind":"PING"}}`},
		{name: "nested case variant is not identity", cfg: noMapping, body: `{"id":"evt_1","type":"PING","data":{"id":"a","ID":"b"}}`},
		{name: "duplicate top-level key", cfg: noMapping, body: `{"id":"evt_1","id":"evt_2"}`, wantErr: true},
		{name: "duplicate escaped key", cfg: noMapping, body: `{"id":"evt_1","\u0069d":"evt_2"}`, wantErr: true},
		{name: "duplicate nested key", cfg: both, body: `{"meta":{"id":"evt_1","id":"evt_2","kind":"PING"}}`, wantErr: true},
		{name: "duplicate key inside array", cfg: noMapping, body: `{"id":"evt_1","rows":[[{"a":1,"a":2}]]}`, wantErr: true},
		{name: "same key in sibling objects", cfg: noMapping, body: `{"id":"evt_1","type":"PING","rows":[{"a":1},{"a":1}],"b":["a","a"]}`},
	} {
		meta, err := ExtractEventMetadata(nil, []byte(tc.body), []byte(tc.cfg))
		if tc.wantErr {
			if !errors.Is(err, adapter.ErrInvalidPayload) {
				t.Errorf("%s: err = %v, want ErrInvalidPayload", tc.name, err)
			}
			continue
		}
		if err != nil || meta != (EventMetadata{ExternalEventID: "evt_1", ProviderEventType: "PING"}) {
			t.Errorf("%s: ExtractEventMetadata() = (%+v, %v), want evt_1/PING", tc.name, meta, err)
		}
	}
}

func TestNormalizeRequiresMappedOccurredAtForFinancialEvents(t *testing.T) {
	t.Parallel()

	receivedAt := time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)
	normalize := func(body string) (adapter.NormalizationResult, error) {
		return New().Normalize(t.Context(), adapter.NormalizeInput{
			RawEventCreatedAt: receivedAt,
			RawBody:           []byte(body),
			SourceConfig: json.RawMessage(`{"mapping":{
				"external_object_id":"$.sale","occurred_at":"$.at","amount_minor":"$.cents",
				"default_currency":"USD","default_direction":"credit","default_status":"settled",
				"non_financial_event_types":["PING"]
			}}`),
		})
	}

	for _, body := range []string{
		`{"id":"evt_017","type":"SALE","sale":"ch_017","cents":2450}`,
		`{"id":"evt_017","type":"SALE","sale":"ch_017","cents":2450,"at":null}`,
	} {
		if _, err := normalize(body); !errors.Is(err, adapter.ErrUnparseablePayload) || !strings.Contains(err.Error(), "missing occurred_at at $.at") {
			t.Fatalf("Normalize(%s) err = %v, want ErrUnparseablePayload for missing occurred_at", body, err)
		}
	}

	res, err := normalize(`{"id":"evt_ping","type":"PING"}`)
	if err != nil || !res.Event.OccurredAt.Equal(receivedAt) || len(res.LedgerEntries) != 0 {
		t.Fatalf("Normalize(non-financial) = (%+v, %v), want fallback to %s", res, err, receivedAt)
	}

	atLimit := fmt.Sprintf(`{"id":"evt_017","type":"SALE","sale":"ch_017","at":1772359201,"cents":%d}`, domain.MaxSafeAmountMinor)
	if res, err = normalize(atLimit); err != nil || res.LedgerEntries[0].AmountMinor != domain.MaxSafeAmountMinor {
		t.Fatalf("Normalize(MaxSafeAmountMinor) = (%+v, %v)", res, err)
	}
	overLimit := fmt.Sprintf(`{"id":"evt_017","type":"SALE","sale":"ch_017","at":1772359201,"cents":%d}`, domain.MaxSafeAmountMinor+1)
	if _, err = normalize(overLimit); !errors.Is(err, adapter.ErrUnparseablePayload) {
		t.Fatalf("Normalize(MaxSafeAmountMinor+1) err = %v, want ErrUnparseablePayload", err)
	}
}

func TestOverlongEventTypeIsRejectedNotTruncated(t *testing.T) {
	t.Parallel()

	maxType := strings.Repeat("t", domain.MaxExternalIDLength)
	for _, tc := range []struct {
		eventType string
		wantErr   bool
	}{
		{eventType: maxType},
		{eventType: maxType + "t", wantErr: true},
	} {
		body := []byte(`{"id":"evt_1","type":"` + tc.eventType + `"}`)
		for _, input := range []adapter.ClassifyInput{
			{ProviderEventType: tc.eventType},
			{RawBody: body},
		} {
			got, err := New().ClassifyEvent(t.Context(), input)
			if tc.wantErr {
				if !errors.Is(err, adapter.ErrInvalidPayload) {
					t.Fatalf("ClassifyEvent(%d bytes) err = %v, want ErrInvalidPayload", len(tc.eventType), err)
				}
				continue
			}
			if err != nil || got.ProviderEventType != tc.eventType {
				t.Fatalf("ClassifyEvent(%d bytes) = (%+v, %v)", len(tc.eventType), got, err)
			}
		}
		_, err := New().Normalize(t.Context(), adapter.NormalizeInput{ProviderEventType: tc.eventType, RawBody: body})
		if tc.wantErr != errors.Is(err, adapter.ErrUnparseablePayload) || (!tc.wantErr && err != nil) {
			t.Fatalf("Normalize(%d-byte type) err = %v, wantErr %t", len(tc.eventType), err, tc.wantErr)
		}
	}
}

func TestConfigCache(t *testing.T) {
	t.Parallel()

	rawFor := func(i int) []byte {
		return fmt.Appendf(nil, `{"signature_header":"X-Sig-%d","mapping":{"event_type":"$.kind_%d","event_type_map":{"A":"payment.succeeded"}}}`, i, i)
	}

	var cache configCache
	first, err := cache.load(rawFor(0))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}
	second, err := cache.load(rawFor(0))
	if err != nil || second.Mapping != first.Mapping {
		t.Fatalf("second load() recompiled the mapping (err = %v)", err)
	}
	owned, err := ParseAndValidateConfig(rawFor(0))
	if err != nil || owned.Mapping == first.Mapping {
		t.Fatalf("ParseAndValidateConfig() must return a caller-owned mapping (err = %v)", err)
	}

	if _, err = cache.load([]byte(`{"unknown":1}`)); err == nil {
		t.Fatal("load(invalid) succeeded, want error")
	}
	oversized := append(rawFor(1), strings.Repeat(" ", maxCachedConfigBytes)...)
	if _, err = cache.load(oversized); err != nil {
		t.Fatalf("load(oversized) error = %v", err)
	}
	if len(cache.entries) != 1 {
		t.Fatalf("len(entries) = %d, want 1 (invalid and oversized configs must not be cached)", len(cache.entries))
	}

	// More distinct configs than the cap, read concurrently: run under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range maxCachedConfigs + 50 {
				cfg, loadErr := cache.load(rawFor(i))
				if loadErr != nil || cfg.SignatureHeader != fmt.Sprintf("X-Sig-%d", i) {
					t.Errorf("load(%d) = (%q, %v)", i, cfg.SignatureHeader, loadErr)
					return
				}
				if canonical, _ := classifyEvent(cfg, "A"); canonical != domain.EventPaymentSucceeded {
					t.Errorf("classifyEvent(%d) = %q", i, canonical)
					return
				}
			}
		})
	}
	wg.Wait()
	if len(cache.entries) != maxCachedConfigs {
		t.Fatalf("len(entries) = %d, want %d", len(cache.entries), maxCachedConfigs)
	}
}

func TestConfigIdentityPaths(t *testing.T) {
	t.Parallel()

	for config, want := range map[string][2]string{
		`{}`: {"", ""},
		`{"mapping":{"external_event_id":"$.id","event_type":"$.type"}}`:          {"$.id", "$.type"},
		`{"mapping":{"external_object_id":"$.data.id"}}`:                          {"", ""},
		`{"mapping":{"external_event_id":"$.meta.uid"}}`:                          {"$.meta.uid", ""},
		`{"mapping":{"event_type":"$['kind']"}}`:                                  {"", "$['kind']"},
		`{"mapping":{"external_event_id":"$.meta.uid","event_type":"$['kind']"}}`: {"$.meta.uid", "$['kind']"},
	} {
		cfg, err := ParseAndValidateConfig([]byte(config))
		if err != nil {
			t.Fatalf("ParseAndValidateConfig(%s) error = %v", config, err)
		}
		if eventID, eventType := cfg.IdentityPaths(); eventID != want[0] || eventType != want[1] {
			t.Errorf("IdentityPaths() of %s = (%s, %s), want %v", config, eventID, eventType, want)
		}
	}
}

func TestAdapterMethodsShareConfigConcurrently(t *testing.T) {
	t.Parallel()

	cfg := json.RawMessage(`{"timestamp_header":"","mapping":{"event_type":"$.kind","event_type_map":{"SALE":"payment.succeeded"}}}`)
	body := []byte(`{"id":"evt_017","kind":"SALE"}`)
	secret := []byte("synthetic_custom_primary_secret")
	parsed, err := ParseAndValidateConfig(cfg)
	if err != nil {
		t.Fatalf("ParseAndValidateConfig() error = %v", err)
	}
	sig, err := ComputeSignature(parsed, secret, "", body)
	if err != nil {
		t.Fatalf("ComputeSignature() error = %v", err)
	}

	a := New()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if vErr := a.VerifySignature(t.Context(), adapter.VerifyInput{
				Headers:       http.Header{"X-Webhook-Signature": {sig}},
				RawBody:       body,
				PrimarySecret: secret,
				SourceConfig:  cfg,
			}); vErr != nil {
				t.Errorf("VerifySignature() error = %v", vErr)
			}
			if got, cErr := a.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: body, SourceConfig: cfg}); cErr != nil || got.CanonicalType != domain.EventPaymentSucceeded {
				t.Errorf("ClassifyEvent() = (%+v, %v)", got, cErr)
			}
			if _, nErr := a.Normalize(t.Context(), adapter.NormalizeInput{RawBody: body, SourceConfig: cfg}); nErr != nil {
				t.Errorf("Normalize() error = %v", nErr)
			}
		})
	}
	wg.Wait()
}

func TestOutgoingCustomPaymentInfersTransfer(t *testing.T) {
	t.Parallel()

	cfg := json.RawMessage(`{
		"mapping": {
			"external_event_id": "$.id",
			"event_type": "$.kind",
			"external_object_id": "$.order_id",
			"occurred_at": "$.at",
			"amount_minor": "$.amount",
			"currency": "$.ccy",
			"direction": "$.dir",
			"status": "$.status",
			"direction_map": {"IN": "credit", "OUT": "debit"},
			"status_map": {"SETTLED": "settled", "FAILED": "failed", "REVERSED": "reversed"}
		}
	}`)
	a := New()
	baseInput := adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC),
		SourceConfig:      cfg,
	}

	for _, tc := range []struct {
		name       string
		body       string
		wantEntry  domain.EntryType
		wantDir    domain.Direction
		wantStat   domain.TransactionStatus
		wantAmount int64
	}{
		{
			name:      "settled outgoing payment infers transfer",
			body:      `{"id":"evt_out_1","kind":"payment.out","order_id":"ord_out_1","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"OUT","status":"SETTLED"}`,
			wantEntry: domain.EntryTransfer, wantDir: domain.DirectionDebit, wantStat: domain.StatusSettled, wantAmount: 1000,
		},
		{
			name:      "failed outgoing payment infers transfer",
			body:      `{"id":"evt_out_2","kind":"payment.out","order_id":"ord_out_2","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"OUT","status":"FAILED"}`,
			wantEntry: domain.EntryTransfer, wantDir: domain.DirectionDebit, wantStat: domain.StatusFailed, wantAmount: 1000,
		},
		{
			name:      "payment.refunded debit infers refund",
			body:      `{"id":"evt_ref_1","kind":"payment.refunded","order_id":"ord_ref_1","at":"2026-03-01T10:00:00Z","amount":400,"ccy":"USD","dir":"OUT","status":"SETTLED"}`,
			wantEntry: domain.EntryRefund, wantDir: domain.DirectionDebit, wantStat: domain.StatusSettled, wantAmount: 400,
		},
		{
			name:      "payment.refunded credit forces debit refund",
			body:      `{"id":"evt_ref_2","kind":"payment.refunded","order_id":"ord_ref_2","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"IN","status":"REVERSED"}`,
			wantEntry: domain.EntryRefund, wantDir: domain.DirectionDebit, wantStat: domain.StatusReversed, wantAmount: 1000,
		},
		{
			name:      "refund.succeeded credit forces debit refund",
			body:      `{"id":"evt_ref_3","kind":"refund.succeeded","order_id":"ord_ref_3","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"IN","status":"SETTLED"}`,
			wantEntry: domain.EntryRefund, wantDir: domain.DirectionDebit, wantStat: domain.StatusSettled, wantAmount: 1000,
		},
		{
			name:      "refund.failed credit stays credit refund",
			body:      `{"id":"evt_ref_4","kind":"refund.failed","order_id":"ord_ref_4","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"IN","status":"SETTLED"}`,
			wantEntry: domain.EntryRefund, wantDir: domain.DirectionCredit, wantStat: domain.StatusSettled, wantAmount: 1000,
		},
		{
			name:      "settled payment.captured credit infers settlement",
			body:      `{"id":"evt_cap_1","kind":"payment.captured","order_id":"ord_cap_1","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"IN","status":"SETTLED"}`,
			wantEntry: domain.EntrySettlement, wantDir: domain.DirectionCredit, wantStat: domain.StatusSettled, wantAmount: 1000,
		},
		{
			name:      "payment.returned debit still infers settlement",
			body:      `{"id":"evt_ret_1","kind":"payment.returned","order_id":"ord_ret_1","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"OUT","status":"SETTLED"}`,
			wantEntry: domain.EntrySettlement, wantDir: domain.DirectionDebit, wantStat: domain.StatusSettled, wantAmount: 1000,
		},
		{
			name:      "reversed debit still infers settlement",
			body:      `{"id":"evt_rev_1","kind":"payment.out","order_id":"ord_rev_1","at":"2026-03-01T10:00:00Z","amount":1000,"ccy":"USD","dir":"OUT","status":"REVERSED"}`,
			wantEntry: domain.EntrySettlement, wantDir: domain.DirectionDebit, wantStat: domain.StatusReversed, wantAmount: 1000,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := baseInput
			in.RawBody = []byte(tc.body)
			res, err := a.Normalize(t.Context(), in)
			if err != nil {
				t.Fatalf("Normalize() error = %v", err)
			}
			if len(res.LedgerEntries) != 1 {
				t.Fatalf("len(LedgerEntries) = %d, want 1", len(res.LedgerEntries))
			}
			got := res.LedgerEntries[0]
			if got.EntryType != tc.wantEntry || got.Direction != tc.wantDir || got.Status != tc.wantStat || got.AmountMinor != tc.wantAmount {
				t.Fatalf("entry = (%s, %s, %s, %d), want (%s, %s, %s, %d)",
					got.EntryType, got.Direction, got.Status, got.AmountMinor,
					tc.wantEntry, tc.wantDir, tc.wantStat, tc.wantAmount)
			}
		})
	}
}
