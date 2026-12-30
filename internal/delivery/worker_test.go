package delivery

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/netguard"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type errReadCloser struct{ err error }

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

func TestRequestErrorRedactsURLAndNetworkAddresses(t *testing.T) {
	t.Parallel()

	localAddr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 65205}
	remoteAddr := &net.TCPAddr{IP: net.ParseIP("10.20.30.40"), Port: 443}

	cases := []struct {
		name      string
		err       error
		want      string
		forbidden []string
	}{
		{
			name: "dns failure hides resolver and host",
			err: &url.Error{
				Op:  "Post",
				URL: "https://internal.corp/?token=hunter2",
				Err: &net.OpError{
					Op:  "dial",
					Net: "tcp",
					Err: &net.DNSError{
						Err:    "no such host",
						Name:   "internal.corp",
						Server: "192.168.0.1:53",
					},
				},
			},
			want:      "dns lookup failed",
			forbidden: []string{"hunter2", "192.168.0.1", "internal.corp"},
		},
		{
			name: "dns timeout hides resolver",
			err: &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: &net.DNSError{
					Err:       "i/o timeout",
					Name:      "slow.example",
					Server:    "10.0.0.2:53",
					IsTimeout: true,
				},
			},
			want:      "dns lookup timed out",
			forbidden: []string{"10.0.0.2", "slow.example"},
		},
		{
			name: "op error dial refused hides resolved ip",
			err: &url.Error{
				Op:  "Post",
				URL: "https://hooks.example.com/?api_key=secret",
				Err: &net.OpError{
					Op:     "dial",
					Net:    "tcp",
					Source: localAddr,
					Addr:   remoteAddr,
					Err:    os.NewSyscallError("connect", syscall.ECONNREFUSED),
				},
			},
			want:      "dial: connect: connection refused",
			forbidden: []string{"secret", "127.0.0.1", "65205", "10.20.30.40"},
		},
		{
			name: "op error read reset hides local and remote sockets",
			err: &net.OpError{
				Op:     "read",
				Net:    "tcp",
				Source: localAddr,
				Addr:   remoteAddr,
				Err:    os.NewSyscallError("read", syscall.ECONNRESET),
			},
			want:      "read: connection reset by peer",
			forbidden: []string{"127.0.0.1", "65205", "10.20.30.40"},
		},
		{
			name: "addr error hides address",
			err: &net.AddrError{
				Err:  "missing port in address",
				Addr: "192.168.1.99",
			},
			want:      "missing port in address",
			forbidden: []string{"192.168.1.99"},
		},
		{
			name: "plain url error preserves inner reason without query",
			err: &url.Error{
				Op:  "Post",
				URL: "https://hooks.example.com/?token=hunter2",
				Err: io.EOF,
			},
			want:      "EOF",
			forbidden: []string{"hunter2"},
		},
		{
			name: "non-network error passes through",
			err:  errors.New("unexpected EOF"),
			want: "unexpected EOF",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := requestError(tc.err)
			if got != tc.want {
				t.Errorf("requestError() = %q, want %q", got, tc.want)
			}
			for _, secret := range tc.forbidden {
				if strings.Contains(got, secret) {
					t.Errorf("requestError() = %q, leaked %q", got, secret)
				}
			}
		})
	}
}

func TestWorkerSendRedactsBodyReadError(t *testing.T) {
	t.Parallel()

	bodyErr := &net.OpError{
		Op:     "read",
		Net:    "tcp",
		Source: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53091},
		Addr:   &net.TCPAddr{IP: net.ParseIP("10.20.30.40"), Port: 443},
		Err:    os.NewSyscallError("read", syscall.ECONNRESET),
	}

	for _, tc := range []struct {
		name        string
		statusCode  int
		wantOutcome string
		wantErr     string
	}{
		{
			name:        "200 with mid-body reset",
			statusCode:  http.StatusOK,
			wantOutcome: outcomeDelivered,
			wantErr:     "read: connection reset by peer",
		},
		{
			name:        "500 with mid-body reset",
			statusCode:  http.StatusInternalServerError,
			wantOutcome: outcomeFailed,
			wantErr:     "receiver returned HTTP 500; read: connection reset by peer",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tc.statusCode,
					Header:     make(http.Header),
					Body:       errReadCloser{err: bodyErr},
				}, nil
			})
			w := &Worker{
				client: netguard.NewSafeHTTPClient(0, transport),
				opts:   WorkerOptions{MaxResponseBytes: maxSnippetBytes},
			}
			attempt := &claimedAttempt{
				admission: admission{
					delivery: sqlcgen.Delivery{
						ID:             uuid.New(),
						TenantID:       uuid.New(),
						RouteID:        uuid.New(),
						IdempotencyKey: "idem_body_reset",
					},
					revision: sqlcgen.RouteRevision{
						DestinationUrl: "https://hooks.example.com/events?token=hunter2",
						TimeoutMs:      5000,
					},
				},
				payload:       []byte(`{"ok":true}`),
				primarySecret: []byte("test_signing_secret_0123456789ab"),
				startedAt:     testStart,
			}

			res := w.send(t.Context(), attempt)
			if res.outcome != tc.wantOutcome {
				t.Fatalf("outcome = %q, want %q", res.outcome, tc.wantOutcome)
			}
			if res.errorMessage != tc.wantErr {
				t.Fatalf("errorMessage = %q, want %q", res.errorMessage, tc.wantErr)
			}
			for _, leaked := range []string{"127.0.0.1", "53091", "10.20.30.40", "hunter2"} {
				if strings.Contains(res.errorMessage, leaked) {
					t.Errorf("errorMessage = %q, leaked %q", res.errorMessage, leaked)
				}
			}
		})
	}
}

func TestWorkerPaceDeferralSpreadsBusyRouteBacklog(t *testing.T) {
	t.Parallel()

	w := &Worker{
		opts: WorkerOptions{
			Now:        func() time.Time { return testStart },
			MaxBackoff: 5 * time.Minute,
		},
		pacer:          make(map[routeKey]*routePaceState),
		tenantInFlight: make(map[uuid.UUID]int),
	}
	slowKey := routeKey{tenantID: uuid.New(), environment: "sandbox", routeID: uuid.New()}
	otherKey := routeKey{tenantID: uuid.New(), environment: "sandbox", routeID: uuid.New()}
	policy := RoutePolicy{
		MaxConcurrency:          10,
		RateLimitPerSec:         100,
		BreakerFailureThreshold: 5,
		BreakerCooldown:         30 * time.Second,
	}

	// Simulate observed 1s latency on the slow route: drain rate is 10/s (100ms), paced at 4x (25ms).
	w.recordRouteLatency(slowKey, time.Second)

	first := w.paceDeferral(slowKey, testStart, concurrencyRetryAfter, policy, ReasonConcurrencyLimited)
	if first != concurrencyRetryAfter {
		t.Fatalf("first deferral = %v, want %v", first, concurrencyRetryAfter)
	}
	second := w.paceDeferral(slowKey, testStart, concurrencyRetryAfter, policy, ReasonConcurrencyLimited)
	if second != concurrencyRetryAfter+25*time.Millisecond {
		t.Fatalf("second deferral = %v, want %v", second, concurrencyRetryAfter+25*time.Millisecond)
	}

	// A 10,000-delivery burst stays inside MaxBackoff and keeps first-second wakeups low (~20).
	firstSecond := 0
	for range 9998 {
		d := w.paceDeferral(slowKey, testStart, concurrencyRetryAfter, policy, ReasonConcurrencyLimited)
		if d < concurrencyRetryAfter || d > w.opts.MaxBackoff {
			t.Fatalf("paced deferral %v outside [%v, %v]", d, concurrencyRetryAfter, w.opts.MaxBackoff)
		}
		if d < time.Second {
			firstSecond++
		}
	}
	if firstSecond > 40 {
		t.Fatalf("%d of 10,000 deferred jobs woke in the first second, want <= 40", firstSecond)
	}

	// Another tenant's route is completely unaffected.
	if got := w.paceDeferral(otherKey, testStart, concurrencyRetryAfter, policy, ReasonConcurrencyLimited); got != concurrencyRetryAfter {
		t.Fatalf("other tenant first deferral = %v, want %v", got, concurrencyRetryAfter)
	}
}

func TestWorkerPaceDeferralRespectsRateLimitAndFastRoutes(t *testing.T) {
	t.Parallel()

	w := &Worker{
		opts: WorkerOptions{
			Now:                     func() time.Time { return testStart },
			MaxBackoff:              5 * time.Minute,
			PerTenantConcurrencyCap: 10,
		},
		pacer:          make(map[routeKey]*routePaceState),
		tenantInFlight: make(map[uuid.UUID]int),
	}
	fastKey := routeKey{tenantID: uuid.New(), environment: "sandbox", routeID: uuid.New()}
	policy := RoutePolicy{
		MaxConcurrency:          10,
		RateLimitPerSec:         50, // 20ms per slot -> 5ms paced step
		BreakerFailureThreshold: 5,
		BreakerCooldown:         30 * time.Second,
	}

	// Fast route (20ms latency) paces at 4x rate limit (5ms).
	w.recordRouteLatency(fastKey, 20*time.Millisecond)
	d1 := w.paceDeferral(fastKey, testStart, 200*time.Millisecond, policy, ReasonRateLimited)
	d2 := w.paceDeferral(fastKey, testStart, 200*time.Millisecond, policy, ReasonRateLimited)
	if d1 != 200*time.Millisecond || d2 != 205*time.Millisecond {
		t.Fatalf("fast rate-limited slots = (%v, %v), want (200ms, 205ms)", d1, d2)
	}

	// Tenant-level concurrency deferral uses the tenant's recorded latency across its routes.
	slowTenantID := uuid.New()
	w.recordRouteLatency(routeKey{tenantID: slowTenantID, environment: "sandbox", routeID: uuid.New()}, time.Second)
	t1 := w.paceDeferral(routeKey{tenantID: slowTenantID}, testStart, concurrencyRetryAfter, policy, ReasonTenantConcurrencyLimited)
	t2 := w.paceDeferral(routeKey{tenantID: slowTenantID}, testStart, concurrencyRetryAfter, policy, ReasonTenantConcurrencyLimited)
	if t1 != concurrencyRetryAfter || t2 != concurrencyRetryAfter+25*time.Millisecond {
		t.Fatalf("tenant concurrency slots = (%v, %v), want (%v, %v)", t1, t2, concurrencyRetryAfter, concurrencyRetryAfter+25*time.Millisecond)
	}

	// Probing uses at least minProbePaceStep so a thundering herd after cooldown stays spaced.
	probeKey := routeKey{tenantID: uuid.New(), environment: "sandbox", routeID: uuid.New()}
	p1 := w.paceDeferral(probeKey, testStart, time.Second, policy, ReasonCircuitProbing)
	p2 := w.paceDeferral(probeKey, testStart, time.Second, policy, ReasonCircuitProbing)
	if p1 != time.Second || p2 != time.Second+minProbePaceStep {
		t.Fatalf("probing slots = (%v, %v), want (1s, %v)", p1, p2, time.Second+minProbePaceStep)
	}
}

func TestWorkerPerTenantConcurrencyCap(t *testing.T) {
	t.Parallel()

	w := &Worker{
		opts:           WorkerOptions{PerTenantConcurrencyCap: 2},
		pacer:          make(map[routeKey]*routePaceState),
		tenantInFlight: make(map[uuid.UUID]int),
	}
	tenantA, tenantB := uuid.New(), uuid.New()

	if !w.acquireTenantSlot(tenantA) {
		t.Fatal("tenant A should acquire first slot")
	}
	if !w.acquireTenantSlot(tenantA) {
		t.Fatal("tenant A should acquire second slot")
	}
	if w.acquireTenantSlot(tenantA) {
		t.Fatal("tenant A exceeded PerTenantConcurrencyCap")
	}
	if !w.acquireTenantSlot(tenantB) {
		t.Fatal("tenant B should not be blocked by tenant A")
	}

	w.releaseTenantSlot(tenantA)
	if !w.acquireTenantSlot(tenantA) {
		t.Fatal("tenant A should re-acquire after release")
	}
	w.releaseTenantSlot(tenantA)
	w.releaseTenantSlot(tenantA)
	w.releaseTenantSlot(tenantB)

	if len(w.tenantInFlight) != 0 {
		t.Fatalf("tenantInFlight not cleaned up: %v", w.tenantInFlight)
	}
}
