package ingest

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestVerifyStripeSignature(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000500, 0)
	primary := []byte("synthetic_stripe_primary_secret")
	secondary := []byte("synthetic_stripe_secondary_secret")
	rawBody := []byte(`{ "id" : "evt_synth_001", "type" : "payment_intent.succeeded", "amount_minor" : 1999 }`)

	validHeader := http.Header{}
	validHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(primary, now.Add(-30*time.Second), rawBody))
	if err := VerifySignature(ProviderStripe, validHeader, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(valid primary) error = %v", err)
	}

	secondaryHeader := http.Header{}
	secondaryHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(secondary, now.Add(-10*time.Second), rawBody))
	if err := VerifySignature(ProviderStripe, secondaryHeader, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(valid secondary) error = %v", err)
	}

	multiHeader := http.Header{}
	ts := strconv.FormatInt(now.Unix(), 10)
	multiHeader.Set("Stripe-Signature", "t="+ts+",v1="+strings.Repeat("00", 32)+","+strings.TrimPrefix(ComputeStripeSignatureHeader(primary, now, rawBody), "t="+ts+","))
	if err := VerifySignature(ProviderStripe, multiHeader, rawBody, primary, nil, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(multi v1) error = %v", err)
	}

	alteredBody := []byte(`{"id":"evt_synth_001","type":"payment_intent.succeeded","amount_minor":1999}`)
	if err := VerifySignature(ProviderStripe, validHeader, alteredBody, primary, secondary, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySignature(altered wire bytes) err = %v, want ErrInvalidSignature", err)
	}

	expiredHeader := http.Header{}
	expiredHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(primary, now.Add(-10*time.Minute), rawBody))
	if err := VerifySignature(ProviderStripe, expiredHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(expired) err = %v, want ErrTimestampExpired", err)
	}

	forgedExpiredHeader := http.Header{}
	forgedExpiredHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader([]byte("forged"), now.Add(-10*time.Minute), rawBody))
	if err := VerifySignature(ProviderStripe, forgedExpiredHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySignature(forged expired) err = %v, want ErrInvalidSignature", err)
	}

	for _, farUnix := range []int64{now.Add(10 * time.Minute).Unix(), 20000000000, math.MaxInt64} {
		farTS := strconv.FormatInt(farUnix, 10)
		farHeader := http.Header{}
		farHeader.Set("Stripe-Signature", "t="+farTS+",v1="+strings.ToLower(strings.TrimPrefix(ComputeCustomHMACSignature(primary, farTS, rawBody), "sha256=")))
		if err := VerifySignature(ProviderStripe, farHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("VerifySignature(far-future t=%d) err = %v, want ErrTimestampExpired", farUnix, err)
		}
	}

	tooManyV1 := "t=" + ts + strings.Repeat(",v1="+strings.Repeat("aa", 32), maxStripeV1Signatures+1)
	badHeaders := []string{
		"",
		"t=1700000500",
		"v1=abcd",
		"t=notanumber,v1=" + strings.Repeat("aa", 32),
		"t=" + ts + ",t=" + ts + ",v1=" + strings.TrimPrefix(ComputeCustomHMACSignature(primary, ts, rawBody), "sha256="),
		"t=,t=" + ts + ",v1=" + strings.TrimPrefix(ComputeCustomHMACSignature(primary, ts, rawBody), "sha256="),
		tooManyV1,
		"t=" + ts + ",v1=" + strings.Repeat("a", maxStripeSignatureHeaderBytes),
	}
	for _, bad := range badHeaders {
		h := http.Header{}
		if bad != "" {
			h.Set("Stripe-Signature", bad)
		}
		if err := VerifySignature(ProviderStripe, h, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifySignature(bad len=%d) err = %v, want ErrInvalidSignature", len(bad), err)
		}
	}
}

func TestVerifyCustomHMACSignature(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000500, 0)
	primary := []byte("synthetic_custom_primary_secret")
	secondary := []byte("synthetic_custom_secondary_secret")
	rawBody := []byte(`{"id":"custom_evt_001","type":"transfer.settled","amount_minor":450000}`)

	tsUnix := strconv.FormatInt(now.Unix(), 10)
	h := http.Header{}
	h.Set("X-Webhook-Timestamp", tsUnix)
	h.Set("X-Webhook-Signature", "SHA256="+strings.TrimPrefix(ComputeCustomHMACSignature(primary, tsUnix, rawBody), "sha256="))
	if err := VerifySignature(ProviderCustomHMAC, h, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(custom default) error = %v", err)
	}

	cfg := []byte(`{"signature_header":"X-Partner-Sig","timestamp_header":"X-Partner-Time"}`)
	tsRFC := now.UTC().Format(time.RFC3339)
	h2 := http.Header{}
	h2.Set("X-Partner-Time", tsRFC)
	h2.Set("X-Partner-Sig", strings.TrimPrefix(ComputeCustomHMACSignature(secondary, tsRFC, rawBody), "sha256="))
	if err := VerifySignature(ProviderCustomHMAC, h2, rawBody, primary, secondary, 5*time.Minute, cfg, now); err != nil {
		t.Fatalf("VerifySignature(custom config + secondary) error = %v", err)
	}

	farRFC := "9999-12-31T23:59:59Z"
	hFar := http.Header{}
	hFar.Set("X-Webhook-Timestamp", farRFC)
	hFar.Set("X-Webhook-Signature", ComputeCustomHMACSignature(primary, farRFC, rawBody))
	if err := VerifySignature(ProviderCustomHMAC, hFar, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(custom year-9999) err = %v, want ErrTimestampExpired", err)
	}

	if err := VerifySignature("unknown_provider", h, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrUnsupportedProvider) {
		t.Fatalf("VerifySignature(unsupported) err = %v, want ErrUnsupportedProvider", err)
	}
}

func TestExtractEventMetadataAndScrubHeaders(t *testing.T) {
	t.Parallel()

	largeIDBody := []byte(`{"id":9007199254740993,"type":"payout.paid"}`)
	meta, err := ExtractEventMetadata(ProviderCustomHMAC, http.Header{}, largeIDBody, nil)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(custom large int id) error = %v", err)
	}
	if meta.ExternalEventID != "9007199254740993" || meta.ProviderEventType != "payout.paid" {
		t.Fatalf("unexpected custom meta = %+v", meta)
	}

	if _, stripeErr := ExtractEventMetadata(ProviderStripe, http.Header{}, largeIDBody, nil); !errors.Is(stripeErr, ErrInvalidPayload) {
		t.Fatalf("Stripe non-string id err = %v, want ErrInvalidPayload", stripeErr)
	}

	// Unsigned headers MUST NOT override the authenticated JSON body event ID or type.
	spoofHdrs := http.Header{}
	spoofHdrs.Set("X-Webhook-Event-Id", "spoofed_header_id")
	spoofHdrs.Set("X-Webhook-Event-Type", "spoofed.type")
	customMeta, err := ExtractEventMetadata(ProviderCustomHMAC, spoofHdrs, largeIDBody, nil)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(custom with spoof headers) error = %v", err)
	}
	if customMeta.ExternalEventID != "9007199254740993" || customMeta.ProviderEventType != "payout.paid" {
		t.Fatalf("unsigned header altered authenticated identity: got %+v", customMeta)
	}

	// Valid surrogate pair and escaped literal backslash-u must pass.
	validUnicodeBody := []byte(`{"id":"evt_\uD83D\uDE00","type":"charge.succeeded","note":"literal \\uD800"}`)
	validMeta, err := ExtractEventMetadata(ProviderStripe, http.Header{}, validUnicodeBody, nil)
	if err != nil || validMeta.ExternalEventID != "evt_😀" {
		t.Fatalf("valid surrogate pair failed: meta=%+v err=%v", validMeta, err)
	}

	// Ambiguous JSON (duplicate keys, case-variants of id/type, trailing tokens, malformed surrogates) MUST fail.
	badPayloads := []struct {
		name string
		body string
	}{
		{name: "duplicate id key", body: `{"id":"evt_1","id":"evt_2","type":"charge.succeeded"}`},
		{name: "case variant ID alongside id", body: `{"id":"evt_1","ID":"evt_2"}`},
		{name: "uppercase ID only", body: `{"ID":"evt_1"}`},
		{name: "case variant TYPE", body: `{"id":"evt_1","type":"a","TYPE":"b"}`},
		{name: "duplicate arbitrary top-level key", body: `{"id":"evt_1","meta":1,"meta":2}`},
		{name: "duplicate nested financial amount key", body: `{"id":"evt_1","type":"charge.succeeded","data":{"amount":100,"amount":999999}}`},
		{name: "duplicate key inside nested array object", body: `{"id":"evt_1","type":"charge.succeeded","items":[{"amount":10,"amount":20}]}`},
		{name: "excessive JSON nesting depth", body: `{"id":"evt_1","deep":` + strings.Repeat(`[`, maxJSONDepth+2) + `1` + strings.Repeat(`]`, maxJSONDepth+2) + `}`},
		{name: "overlong event type rejected instead of truncated", body: `{"id":"evt_1","type":"` + strings.Repeat("t", MaxExternalEventIDLength+1) + `"}`},
		{name: "trailing JSON object", body: `{"id":"evt_1"}{"id":"evt_2"}`},
		{name: "lone high surrogate", body: `{"id":"evt_\uD800"}`},
		{name: "lone low surrogate", body: `{"id":"evt_\uDC00"}`},
		{name: "high surrogate followed by non-surrogate", body: `{"id":"evt_\uD800\u0041"}`},
		{name: "truncated unicode escape", body: `{"id":"evt_\u12"}`},
		{name: "nul unicode escape in id", body: `{"id":"evt_\u0000"}`},
	}
	for _, tc := range badPayloads {
		if _, badErr := ExtractEventMetadata(ProviderStripe, http.Header{}, []byte(tc.body), nil); !errors.Is(badErr, ErrInvalidPayload) {
			t.Fatalf("ExtractEventMetadata(%s) err = %v, want ErrInvalidPayload", tc.name, badErr)
		}
	}

	// Authenticated Stripe events with an identity are kept even when they cannot be classified.
	for body, wantType := range map[string]string{
		`{"id":"evt_1","type":"charge.succeeded"}`:                      "charge.succeeded",
		`{"id":"evt_1","type":"refund.updated","data":{"object":null}}`: "refund.updated",
		`{"id":"evt_1"}`: "",
	} {
		got, keepErr := ExtractEventMetadata(ProviderStripe, http.Header{}, []byte(body), nil)
		if keepErr != nil || got != (EventMetadata{ExternalEventID: "evt_1", ProviderEventType: wantType}) {
			t.Errorf("ExtractEventMetadata(%s) = (%+v, %v), want evt_1 with type %q", body, got, keepErr, wantType)
		}
	}

	hdrs := http.Header{}
	hdrs.Set("Content-Type", "application/json")
	hdrs.Set("User-Agent", "Stripe/1.0")
	hdrs.Set("X-Webhook-Event-Id", "unsigned_id_ignored")
	hdrs.Set("Authorization", "Bearer should_never_be_stored")
	hdrs.Set("Stripe-Signature", "t=1,v1=should_never_be_stored")
	scrubbed, err := ScrubHeaders(hdrs)
	if err != nil {
		t.Fatalf("ScrubHeaders() error = %v", err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(scrubbed, &decoded); err != nil {
		t.Fatalf("Unmarshal(scrubbed) error = %v", err)
	}
	if decoded["content-type"] != "application/json" || decoded["user-agent"] != "Stripe/1.0" {
		t.Fatalf("unexpected allowlisted headers: %+v", decoded)
	}
	if _, hasAuth := decoded["authorization"]; hasAuth {
		t.Fatal("ScrubHeaders leaked Authorization header")
	}
	if _, hasSig := decoded["stripe-signature"]; hasSig {
		t.Fatal("ScrubHeaders leaked Stripe-Signature header")
	}
	if _, hasEventID := decoded["x-webhook-event-id"]; hasEventID {
		t.Fatal("ScrubHeaders unexpectedly persisted unsigned X-Webhook-Event-Id")
	}
}

func TestExtractEventMetadataCustomHMACIdentityRules(t *testing.T) {
	t.Parallel()

	const (
		typeOnly = `{"mapping":{"event_type":"$.meta.kind"}}`
		idOnly   = `{"mapping":{"external_event_id":"$.meta.id"}}`
	)
	for _, tc := range []struct {
		name, cfg, body string
		wantID          string // empty means ErrInvalidPayload
	}{
		{name: "zero id", body: `{"id":0}`, wantID: "0"},
		{name: "integer id", body: `{"id":42}`, wantID: "42"},
		{name: "integer id, type mapped", cfg: typeOnly, body: `{"id":42,"meta":{"kind":"PING"}}`, wantID: "42"},
		{name: "negative id", body: `{"id": -42}`},
		{name: "negative zero id", body: `{"id":-0}`},
		{name: "negative id, type mapped", cfg: typeOnly, body: `{"id":-42,"meta":{"kind":"PING"}}`},
		{name: "negative id, id mapped", cfg: idOnly, body: `{"meta":{"id":-42}}`},
		{name: "leading zero id", body: `{"id":01}`},
		{name: "plus sign id", body: `{"id":+1}`},
		{name: "float id", body: `{"id":1.0}`},
		{name: "exponent id", body: `{"id":1e3}`},
		{name: "whitespace-padded id", body: `{"id":" evt_1"}`},
		{name: "whitespace-padded type", body: `{"id":"evt_1","type":"PING "}`},
		{name: "null id", body: `{"id":null}`},
		{name: "ID variant, type mapped", cfg: typeOnly, body: `{"id":"evt_1","ID":"evt_2","meta":{"kind":"PING"}}`},
		{name: "ID only, type mapped", cfg: typeOnly, body: `{"ID":"evt_1","meta":{"kind":"PING"}}`},
		{name: "TYPE variant, id mapped", cfg: idOnly, body: `{"type":"PING","TYPE":"x","meta":{"id":"evt_1"}}`},
		{name: "ID variant ignored when id mapped", cfg: idOnly, body: `{"ID":"x","meta":{"id":"evt_1"}}`, wantID: "evt_1"},
	} {
		meta, err := ExtractEventMetadata(ProviderCustomHMAC, nil, []byte(tc.body), []byte(tc.cfg))
		if tc.wantID == "" {
			if !errors.Is(err, ErrInvalidPayload) {
				t.Errorf("%s: ExtractEventMetadata() = (%+v, %v), want ErrInvalidPayload", tc.name, meta, err)
			}
			continue
		}
		if err != nil || meta.ExternalEventID != tc.wantID {
			t.Errorf("%s: ExtractEventMetadata() = (%+v, %v), want id %q", tc.name, meta, err, tc.wantID)
		}
	}
}
