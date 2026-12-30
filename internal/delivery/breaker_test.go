package delivery

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

var testStart = time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)

func testPolicy() RoutePolicy {
	return RoutePolicy{MaxConcurrency: 10, RateLimitPerSec: 1000, BreakerFailureThreshold: 3, BreakerCooldown: 30 * time.Second}
}

// testRoute drives one route of a store.
type testRoute struct {
	t       *testing.T
	store   BreakerStore
	tenant  uuid.UUID
	env     string
	routeID uuid.UUID
	policy  RoutePolicy
}

func newTestRoute(t *testing.T, policy RoutePolicy) testRoute {
	t.Helper()
	return testRoute{t, NewMemoryBreakerStore(), uuid.New(), "sandbox", uuid.New(), policy}
}

func (r testRoute) acquire(now time.Time) AcquireOutcome {
	r.t.Helper()
	got, err := r.store.Acquire(r.t.Context(), r.tenant, r.env, r.routeID, r.policy, now)
	if err != nil {
		r.t.Fatalf("Acquire() error = %v", err)
	}
	return got
}

func (r testRoute) admit(now time.Time) string {
	r.t.Helper()
	got := r.acquire(now)
	if !got.Allowed || got.Reason != "" || got.LeaseToken == "" {
		r.t.Fatalf("Acquire() = %+v, want admitted", got)
	}
	return got.LeaseToken
}

func (r testRoute) wantDeferred(now time.Time, reason string, retryAfter time.Duration) {
	r.t.Helper()
	if got, want := r.acquire(now), (AcquireOutcome{Reason: reason, RetryAfter: retryAfter}); got != want {
		r.t.Fatalf("Acquire() = %+v, want %+v", got, want)
	}
}

func (r testRoute) release(token string, result ReleaseResult, now time.Time) {
	r.t.Helper()
	if err := r.store.Release(r.t.Context(), r.tenant, r.env, r.routeID, token, result, r.policy, now); err != nil {
		r.t.Fatalf("Release() error = %v", err)
	}
}

func (r testRoute) trip(now time.Time) {
	r.t.Helper()
	for range r.policy.BreakerFailureThreshold {
		r.release(r.admit(now), ReleaseFailure, now)
	}
}

func TestBreakerLifecycle(t *testing.T) {
	t.Parallel()
	r := newTestRoute(t, testPolicy())
	cooldown := r.policy.BreakerCooldown

	// A success resets the consecutive count, so two more failures do not trip it.
	for _, result := range []ReleaseResult{ReleaseFailure, ReleaseFailure, ReleaseSuccess, ReleaseFailure, ReleaseFailure} {
		r.release(r.admit(testStart), result, testStart)
	}
	r.release(r.admit(testStart), ReleaseFailure, testStart)
	r.wantDeferred(testStart, ReasonCircuitOpen, cooldown)
	r.wantDeferred(testStart.Add(cooldown-time.Millisecond), ReasonCircuitOpen, time.Millisecond)

	// One probe after cooldown; a failed probe reopens for a full cooldown.
	probeAt := testStart.Add(cooldown)
	probe := r.admit(probeAt)
	r.wantDeferred(probeAt, ReasonCircuitProbing, time.Second)
	r.release(probe, ReleaseFailure, probeAt)
	r.wantDeferred(probeAt, ReasonCircuitOpen, cooldown)

	// An aborted probe gives no verdict and hands the probe to the next caller.
	probeAt = probeAt.Add(cooldown)
	r.release(r.admit(probeAt), ReleaseAbort, probeAt)
	probe = r.admit(probeAt)
	r.wantDeferred(probeAt, ReasonCircuitProbing, time.Second)

	// A successful probe closes the breaker and clears the failure count.
	r.release(probe, ReleaseSuccess, probeAt)
	r.release(r.admit(probeAt), ReleaseFailure, probeAt)
	r.release(r.admit(probeAt), ReleaseFailure, probeAt)
	r.admit(probeAt)
}

func TestBreakerProbeRetryAfterUsesShortCooldown(t *testing.T) {
	t.Parallel()
	policy := testPolicy()
	policy.BreakerCooldown = 200 * time.Millisecond
	r := newTestRoute(t, policy)
	r.trip(testStart)
	probeAt := testStart.Add(policy.BreakerCooldown)
	r.admit(probeAt)
	r.wantDeferred(probeAt, ReasonCircuitProbing, policy.BreakerCooldown)
}

func TestBreakerIgnoresStaleResults(t *testing.T) {
	t.Parallel()
	r := newTestRoute(t, testPolicy())
	cooldown := r.policy.BreakerCooldown

	stale := make([]string, 4)
	for i := range stale {
		stale[i] = r.admit(testStart)
	}
	r.trip(testStart)

	// While open: neither closes the breaker nor extends the cooldown.
	later := testStart.Add(cooldown / 2)
	r.release(stale[0], ReleaseSuccess, later)
	r.release(stale[1], ReleaseFailure, later)
	r.wantDeferred(later, ReasonCircuitOpen, cooldown/2)

	// While half-open: the probe stays the only one in flight and still decides.
	probeAt := testStart.Add(cooldown)
	probe := r.admit(probeAt)
	r.release(stale[2], ReleaseSuccess, probeAt)
	r.release(stale[3], ReleaseFailure, probeAt)
	r.wantDeferred(probeAt, ReasonCircuitProbing, time.Second)
	r.release(probe, ReleaseSuccess, probeAt)
	r.admit(probeAt)
}

func TestBreakerDeferredCallerDoesNotTakeProbe(t *testing.T) {
	t.Parallel()
	policy := testPolicy()
	policy.MaxConcurrency = 2
	policy.BreakerFailureThreshold = 1
	r := newTestRoute(t, policy)

	slow, failing := r.admit(testStart), r.admit(testStart)
	r.release(failing, ReleaseFailure, testStart)
	r.policy.MaxConcurrency = 1 // a new revision lowers the cap while slow still holds a slot

	probeAt := testStart.Add(policy.BreakerCooldown)
	r.wantDeferred(probeAt, ReasonConcurrencyLimited, 500*time.Millisecond)
	r.release(slow, ReleaseAbort, probeAt)
	r.release(r.admit(probeAt), ReleaseSuccess, probeAt)
}

func TestConcurrencyLimit(t *testing.T) {
	t.Parallel()
	policy := testPolicy()
	policy.MaxConcurrency = 2
	policy.BreakerFailureThreshold = 1
	r := newTestRoute(t, policy)

	first, second := r.admit(testStart), r.admit(testStart)
	r.wantDeferred(testStart, ReasonConcurrencyLimited, 500*time.Millisecond)
	r.release(first, ReleaseSuccess, testStart)
	r.admit(testStart)
	r.wantDeferred(testStart, ReasonConcurrencyLimited, 500*time.Millisecond)

	// Threshold is 1, so an abort counted as a failure would open the circuit here.
	r.release(second, ReleaseAbort, testStart)
	r.admit(testStart)

	// A second release must not free somebody else's slot.
	err := r.store.Release(t.Context(), r.tenant, r.env, r.routeID, second, ReleaseSuccess, policy, testStart)
	if !errors.Is(err, ErrUnknownLease) {
		t.Fatalf("double Release() error = %v, want ErrUnknownLease", err)
	}
	r.wantDeferred(testStart, ReasonConcurrencyLimited, 500*time.Millisecond)
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	policy := testPolicy()
	policy.RateLimitPerSec = 2
	r := newTestRoute(t, policy)

	r.release(r.admit(testStart), ReleaseSuccess, testStart)
	r.release(r.admit(testStart), ReleaseSuccess, testStart)
	r.wantDeferred(testStart.Add(400*time.Millisecond), ReasonRateLimited, 600*time.Millisecond)
	r.wantDeferred(testStart.Add(-time.Millisecond), ReasonRateLimited, time.Second)

	next := testStart.Add(time.Second)
	r.admit(next)
	r.admit(next)
	r.wantDeferred(next, ReasonRateLimited, time.Second)
}

func TestTenantAndEnvironmentIsolation(t *testing.T) {
	t.Parallel()
	policy := RoutePolicy{MaxConcurrency: 1, RateLimitPerSec: 1, BreakerFailureThreshold: 1, BreakerCooldown: time.Minute}
	base := newTestRoute(t, policy)
	otherTenant, otherEnv, otherRoute := base, base, base
	otherTenant.tenant = uuid.New()
	otherEnv.env = "live"
	otherRoute.routeID = uuid.New()

	token := base.admit(testStart)
	for _, other := range []testRoute{otherTenant, otherEnv, otherRoute} {
		err := other.store.Release(t.Context(), other.tenant, other.env, other.routeID, token, ReleaseFailure, policy, testStart)
		if !errors.Is(err, ErrUnknownLease) {
			t.Fatalf("cross-scope Release() error = %v, want ErrUnknownLease", err)
		}
	}
	base.release(token, ReleaseFailure, testStart)
	base.wantDeferred(testStart, ReasonCircuitOpen, time.Minute)
	for _, other := range []testRoute{otherTenant, otherEnv, otherRoute} {
		other.admit(testStart)
	}
}

func TestBreakerStoreRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	r := newTestRoute(t, testPolicy())

	for _, mutate := range []func(*RoutePolicy){
		func(p *RoutePolicy) { p.MaxConcurrency = 0 },
		func(p *RoutePolicy) { p.RateLimitPerSec = -1 },
		func(p *RoutePolicy) { p.BreakerFailureThreshold = 0 },
		func(p *RoutePolicy) { p.BreakerCooldown = 0 },
	} {
		policy := testPolicy()
		mutate(&policy)
		if _, err := r.store.Acquire(t.Context(), r.tenant, r.env, r.routeID, policy, testStart); !errors.Is(err, ErrInvalidRoutePolicy) {
			t.Errorf("Acquire(%+v) error = %v, want ErrInvalidRoutePolicy", policy, err)
		}
	}
	if _, err := r.store.Acquire(t.Context(), uuid.Nil, r.env, r.routeID, r.policy, testStart); err == nil {
		t.Error("Acquire() accepted a nil tenant")
	}
	if _, err := r.store.Acquire(t.Context(), r.tenant, "", r.routeID, r.policy, testStart); err == nil {
		t.Error("Acquire() accepted an empty environment")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.store.Acquire(canceled, r.tenant, r.env, r.routeID, r.policy, testStart); !errors.Is(err, context.Canceled) {
		t.Errorf("Acquire() error = %v, want context.Canceled", err)
	}

	token := r.admit(testStart)
	var unset ReleaseResult
	if err := r.store.Release(t.Context(), r.tenant, r.env, r.routeID, token, unset, r.policy, testStart); !errors.Is(err, ErrInvalidReleaseResult) {
		t.Errorf("Release() error = %v, want ErrInvalidReleaseResult", err)
	}
	// The rejected release kept the lease, and a canceled context does not block releasing it.
	if err := r.store.Release(canceled, r.tenant, r.env, r.routeID, token, ReleaseSuccess, r.policy, testStart); err != nil {
		t.Errorf("Release() with canceled context error = %v", err)
	}
}

func TestMemoryBreakerStoreConcurrentUse(t *testing.T) {
	t.Parallel()
	policy := testPolicy()
	policy.MaxConcurrency = 4
	r := newTestRoute(t, policy)

	// admitted counts how many of 64 simultaneous callers get a lease; none release.
	admitted := func(now time.Time) (int64, string) {
		var count atomic.Int64
		var token atomic.Value
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				got, err := r.store.Acquire(t.Context(), r.tenant, r.env, r.routeID, r.policy, now)
				if err != nil {
					t.Errorf("Acquire() error = %v", err)
				}
				if got.Allowed {
					count.Add(1)
					token.Store(got.LeaseToken)
				}
			})
		}
		wg.Wait()
		last, ok := token.Load().(string)
		if !ok {
			t.Fatal("no caller was admitted")
		}
		return count.Load(), last
	}

	count, token := admitted(testStart)
	if count != 4 {
		t.Fatalf("admitted %d concurrent attempts, want 4", count)
	}
	r.policy.BreakerFailureThreshold = 1
	r.release(token, ReleaseFailure, testStart)
	if count, _ = admitted(testStart.Add(policy.BreakerCooldown)); count != 1 {
		t.Fatalf("admitted %d concurrent probes, want 1", count)
	}
}

func TestComputeDeferralDelay(t *testing.T) {
	t.Parallel()

	for _, jitter := range []time.Duration{0, -time.Second} {
		if got := ComputeDeferralDelay(time.Minute, jitter); got != time.Minute {
			t.Errorf("ComputeDeferralDelay(1m, %v) = %v, want exactly 1m", jitter, got)
		}
	}

	const base, maxJitter = 30 * time.Second, 30 * time.Second
	lowest, highest := time.Duration(math.MaxInt64), time.Duration(0)
	for range 5000 {
		got := ComputeDeferralDelay(base, maxJitter)
		if got < base || got > base+maxJitter {
			t.Fatalf("got %v, want within [%v, %v]", got, base, base+maxJitter)
		}
		lowest, highest = min(lowest, got), max(highest, got)
	}
	if spread := highest - lowest; spread < maxJitter*9/10 {
		t.Errorf("5000 delays spread over %v, want most of %v", spread, maxJitter)
	}

	// Both ends of the range are reachable.
	seen := map[time.Duration]bool{}
	for range 500 {
		seen[ComputeDeferralDelay(0, 2)] = true
	}
	if len(seen) != 3 || !seen[0] || !seen[2] {
		t.Errorf("ComputeDeferralDelay(0, 2ns) produced %v, want 0, 1 and 2", seen)
	}
}

func TestComputeBackoff(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		attempt        int
		base, maxDelay time.Duration
		want           time.Duration
	}{
		{-1, time.Second, time.Hour, time.Second},
		{0, time.Second, time.Hour, time.Second},
		{1, time.Second, time.Hour, time.Second},
		{2, time.Second, time.Hour, 2 * time.Second},
		{5, time.Second, time.Hour, 16 * time.Second},
		{12, time.Second, time.Hour, 2048 * time.Second},
		{13, time.Second, time.Hour, time.Hour},
		{50, time.Second, time.Hour, time.Hour},
		{math.MaxInt, time.Second, time.Hour, time.Hour},
		{math.MaxInt, time.Second, math.MaxInt64, math.MaxInt64},
		{1, time.Hour, time.Minute, time.Minute},
		{3, 0, time.Hour, 0},
		{3, time.Second, 0, 0},
	} {
		if got := ComputeBackoff(tc.attempt, tc.base, tc.maxDelay, 0); got != tc.want {
			t.Errorf("ComputeBackoff(%d, %v, %v, 0) = %v, want %v", tc.attempt, tc.base, tc.maxDelay, got, tc.want)
		}
	}
}

func TestComputeBackoffJitterBounds(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		jitter   float64
		maxDelay time.Duration
		lower    time.Duration
	}{
		{0.25, 8 * time.Second, 6 * time.Second},
		{1, 8 * time.Second, 0},
		{5, 8 * time.Second, 0},
		{math.Inf(1), math.MaxInt64, 0},
		{math.Nextafter(1, 0), math.MaxInt64, 0},
		{-1, 8 * time.Second, 8 * time.Second},
		{math.Inf(-1), 8 * time.Second, 8 * time.Second},
	} {
		seen := map[time.Duration]bool{}
		for range 500 {
			got := ComputeBackoff(100, time.Second, tc.maxDelay, tc.jitter)
			if got < tc.lower || got > tc.maxDelay || got <= 0 {
				t.Fatalf("jitter %v: got %v, want within [%v, %v]", tc.jitter, got, tc.lower, tc.maxDelay)
			}
			seen[got] = true
		}
		if jittered := len(seen) > 1; jittered != (tc.jitter > 0) {
			t.Errorf("jitter %v produced %d distinct delays", tc.jitter, len(seen))
		}
	}
}
