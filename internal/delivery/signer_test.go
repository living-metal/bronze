package delivery

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
)

var (
	testPrimary   = []byte("synthetic_primary_delivery_secret")
	testSecondary = []byte("synthetic_secondary_delivery_secret")
	testBody      = []byte(`{"id":"evt_017","amount":2450}`)
	testNow       = time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
)

func signedHeaders(t *testing.T, ts time.Time, secondary []byte) http.Header {
	t.Helper()
	h := http.Header{}
	if err := ApplyOutboundHeaders(h, uuid.New(), "idem_021", ts, testBody, testPrimary, secondary); err != nil {
		t.Fatalf("ApplyOutboundHeaders() error = %v", err)
	}
	return h
}

func TestSignOutbound(t *testing.T) {
	t.Parallel()

	sig, ts, err := SignOutbound(testBody, testNow, testPrimary, nil)
	if err != nil {
		t.Fatalf("SignOutbound() error = %v", err)
	}
	// Computed independently with Python's hmac module.
	const want = "v1=37169409eb5d8370f2167d9703b265a4533a947daa0bd6109ed6b14bdc3ca416"
	if sig != want || ts != "1772366400" {
		t.Fatalf("SignOutbound() = (%q, %q), want (%q, 1772366400)", sig, ts, want)
	}

	rotated, _, err := SignOutbound(testBody, testNow, testPrimary, testSecondary)
	if err != nil {
		t.Fatalf("SignOutbound(rotation) error = %v", err)
	}
	if wantRotated := want + ",v1=f937f578bb11d42a7b3f95e0754902c55ad5a3e0cbc4f05513037bc61b3ce847"; rotated != wantRotated {
		t.Fatalf("SignOutbound(rotation) = %q, want %q", rotated, wantRotated)
	}

	if _, _, err := SignOutbound(testBody, testNow, nil, testSecondary); err == nil {
		t.Fatal("SignOutbound(empty primary) succeeded, want error")
	}
}

func TestApplyOutboundHeaders(t *testing.T) {
	t.Parallel()

	id := uuid.New()
	h := http.Header{}
	if err := ApplyOutboundHeaders(h, id, "idem_021", testNow, testBody, testPrimary, nil); err != nil {
		t.Fatalf("ApplyOutboundHeaders() error = %v", err)
	}
	if h.Get(HeaderDeliveryID) != id.String() || h.Get(HeaderIdempotencyKey) != "idem_021" {
		t.Fatalf("identity headers = (%q, %q)", h.Get(HeaderDeliveryID), h.Get(HeaderIdempotencyKey))
	}

	empty := http.Header{}
	if err := ApplyOutboundHeaders(empty, id, "idem_021", testNow, testBody, nil, nil); err == nil {
		t.Error("ApplyOutboundHeaders(empty secret) succeeded, want error")
	}
	if err := ApplyOutboundHeaders(empty, id, "", testNow, testBody, testPrimary, nil); err == nil {
		t.Error("ApplyOutboundHeaders(empty idempotency key) succeeded, want error")
	}
	if len(empty) != 0 {
		t.Errorf("headers set despite error: %v", empty)
	}
}

func TestVerifyOutboundSignature(t *testing.T) {
	t.Parallel()

	const maxAge = 5 * time.Minute
	set := func(name, value string) func(http.Header) {
		return func(h http.Header) { h.Set(name, value) }
	}
	cases := []struct {
		name      string
		signedAt  time.Time
		secondary []byte
		mutate    func(http.Header)
		body      []byte
		secret    []byte
		want      error
	}{
		{name: "single secret"},
		{name: "rotation verifies with primary", secondary: testSecondary},
		{name: "rotation verifies with secondary", secondary: testSecondary, secret: testSecondary},
		{name: "unknown versions ignored", mutate: func(h http.Header) {
			h.Set(HeaderSignature, "v2=future, "+h.Get(HeaderSignature))
		}},
		{name: "oldest accepted", signedAt: testNow.Add(-maxAge)},
		{name: "newest accepted", signedAt: testNow.Add(maxAge)},
		{name: "expired", signedAt: testNow.Add(-maxAge - time.Second), want: adapter.ErrTimestampExpired},
		{name: "future", signedAt: testNow.Add(maxAge + time.Second), want: adapter.ErrTimestampExpired},
		{name: "wrong secret", secret: testSecondary, want: adapter.ErrInvalidSignature},
		{name: "empty secret", secret: []byte{}, want: adapter.ErrInvalidSignature},
		{name: "tampered body", body: []byte(`{"id":"evt_017","amount":2451}`), want: adapter.ErrInvalidSignature},
		{name: "tampered timestamp", mutate: set(HeaderTimestamp, "1772366401"), want: adapter.ErrInvalidSignature},
		{
			name: "forged and expired reports the signature", signedAt: testNow.Add(-time.Hour),
			secret: testSecondary, want: adapter.ErrInvalidSignature,
		},
		{name: "malformed timestamp", mutate: set(HeaderTimestamp, "yesterday"), want: adapter.ErrInvalidSignature},
		{name: "missing timestamp", mutate: func(h http.Header) { h.Del(HeaderTimestamp) }, want: adapter.ErrInvalidSignature},
		{name: "missing signature", mutate: func(h http.Header) { h.Del(HeaderSignature) }, want: adapter.ErrInvalidSignature},
		{name: "repeated signature header", mutate: func(h http.Header) {
			h.Add(HeaderSignature, h.Get(HeaderSignature))
		}, want: adapter.ErrInvalidSignature},
		{name: "signature without version", mutate: func(h http.Header) {
			h.Set(HeaderSignature, strings.TrimPrefix(h.Get(HeaderSignature), "v1="))
		}, want: adapter.ErrInvalidSignature},
		{name: "empty digest", mutate: set(HeaderSignature, "v1="), want: adapter.ErrInvalidSignature},
		{name: "non-hex digest", mutate: set(HeaderSignature, "v1=zz"), want: adapter.ErrInvalidSignature},
		{name: "truncated digest", mutate: func(h http.Header) {
			h.Set(HeaderSignature, h.Get(HeaderSignature)[:35])
		}, want: adapter.ErrInvalidSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signedAt, body, secret := tc.signedAt, tc.body, tc.secret
			if signedAt.IsZero() {
				signedAt = testNow
			}
			if body == nil {
				body = testBody
			}
			if secret == nil {
				secret = testPrimary
			}
			h := signedHeaders(t, signedAt, tc.secondary)
			if tc.mutate != nil {
				tc.mutate(h)
			}
			if err := VerifyOutboundSignature(h, body, secret, maxAge, testNow); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyOutboundSignature() err = %v, want %v", err, tc.want)
			}
		})
	}
}
