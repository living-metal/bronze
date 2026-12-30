package delivery

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
)

// Reasons reported in AcquireOutcome.Reason when an attempt is deferred.
const (
	ReasonCircuitOpen              = "circuit_open"
	ReasonCircuitProbing           = "circuit_probing"
	ReasonConcurrencyLimited       = "concurrency_limited"
	ReasonTenantConcurrencyLimited = "tenant_concurrency_limited"
	ReasonRateLimited              = "rate_limited"
)

const (
	concurrencyRetryAfter = 500 * time.Millisecond
	maxProbeRetryAfter    = time.Second
	rateLimitWindow       = time.Second
)

var (
	// ErrInvalidRoutePolicy indicates a RoutePolicy with a non-positive threshold.
	ErrInvalidRoutePolicy = errors.New("invalid route policy")
	// ErrInvalidReleaseResult indicates an unrecognized ReleaseResult.
	ErrInvalidReleaseResult = errors.New("invalid release result")
	// ErrUnknownLease indicates a lease that was never granted for the route or was already released.
	ErrUnknownLease = errors.New("unknown or already released route lease")
)

// RoutePolicy carries a route's current concurrency, rate-limit and circuit-breaker thresholds. Every field must be positive; zero does not mean unlimited.
type RoutePolicy struct {
	MaxConcurrency          int
	RateLimitPerSec         int
	BreakerFailureThreshold int
	BreakerCooldown         time.Duration
}

// Validate checks that every threshold is positive.
func (p RoutePolicy) Validate() error {
	if p.MaxConcurrency <= 0 || p.RateLimitPerSec <= 0 || p.BreakerFailureThreshold <= 0 || p.BreakerCooldown <= 0 {
		return fmt.Errorf("%w: every threshold must be positive: %+v", ErrInvalidRoutePolicy, p)
	}
	return nil
}

// AcquireOutcome describes why a delivery attempt was admitted or deferred (snoozed).
type AcquireOutcome struct {
	Allowed    bool
	Reason     string        // "" when allowed; otherwise one of the Reason constants
	RetryAfter time.Duration // suggested snooze when Allowed is false
	LeaseToken string        // opaque token to pass to Release when Allowed is true
}

// ReleaseResult tells Release how an admitted attempt ended. The zero value is invalid.
type ReleaseResult int

const (
	// ReleaseSuccess records an acknowledged delivery and closes the breaker.
	ReleaseSuccess ReleaseResult = iota + 1
	// ReleaseFailure records a failed delivery and may open the breaker.
	ReleaseFailure
	// ReleaseAbort frees the slot without a breaker verdict, for an attempt that never made
	// its HTTP call. An aborted half-open probe lets the next caller probe instead.
	ReleaseAbort
)

// BreakerStore coordinates per-route concurrency bounds, rate limits and circuit breakers.
//
// State is keyed by (tenantID, environment, routeID) and never shared across tenants or
// environments. Implementations must be safe for concurrent use and must decide and record
// each admission atomically. A deferred Acquire changes nothing: it takes no slot, uses no
// rate budget and does not start a probe.
//
// Callers must release every admitted lease exactly once, normally with defer, using a context
// that outlives cancellation of the attempt. A store whose state survives its process must
// also expire abandoned leases, or a crashed worker would hold its slot or probe forever.
//
// Only the probe decides a half-open breaker. A result from an older attempt that arrives while
// the breaker is open or half-open frees its slot and nothing else.
type BreakerStore interface {
	// Acquire admits or defers one attempt. An aborted attempt still spends its rate budget.
	Acquire(ctx context.Context, tenantID uuid.UUID, environment string, routeID uuid.UUID,
		policy RoutePolicy, now time.Time) (AcquireOutcome, error)
	// Release frees the slot held by leaseToken and applies result to the breaker. It returns
	// ErrUnknownLease, changing nothing, when the lease is not held on this route.
	Release(ctx context.Context, tenantID uuid.UUID, environment string, routeID uuid.UUID,
		leaseToken string, result ReleaseResult, policy RoutePolicy, now time.Time) error
}

type breakerState string

const (
	breakerClosed   breakerState = "closed"
	breakerOpen     breakerState = "open"
	breakerHalfOpen breakerState = "half_open"
)

type routeKey struct {
	tenantID    uuid.UUID
	environment string
	routeID     uuid.UUID
}

type routeState struct {
	state                 breakerState
	consecutiveFailures   int
	cooldownUntil         time.Time
	halfOpenProbeInFlight bool

	leases map[string]bool // in-flight lease token -> is the half-open probe

	windowStart time.Time
	windowCount int
}

// MemoryBreakerStore is a BreakerStore for a single process. It does not coordinate replicas.
type MemoryBreakerStore struct {
	mu sync.Mutex
	// shortcut: one small entry per route is kept until restart, evict idle routes if route churn grows it.
	routes map[routeKey]*routeState
}

var _ BreakerStore = (*MemoryBreakerStore)(nil)

// NewMemoryBreakerStore returns an empty store in which every breaker is closed.
func NewMemoryBreakerStore() *MemoryBreakerStore {
	return &MemoryBreakerStore{routes: make(map[routeKey]*routeState)}
}

// Acquire implements BreakerStore. The rate limit is a fixed one-second window that starts
// with the first attempt admitted after the previous window ended.
func (s *MemoryBreakerStore) Acquire(ctx context.Context, tenantID uuid.UUID, environment string,
	routeID uuid.UUID, policy RoutePolicy, now time.Time,
) (AcquireOutcome, error) {
	if err := ctx.Err(); err != nil {
		return AcquireOutcome{}, err
	}
	if err := (db.TenantContext{TenantID: tenantID, Environment: db.Environment(environment)}).Validate(); err != nil {
		return AcquireOutcome{}, fmt.Errorf("acquire route lease: %w", err)
	}
	if err := policy.Validate(); err != nil {
		return AcquireOutcome{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key := routeKey{tenantID, environment, routeID}
	r := s.routes[key]
	if r == nil {
		r = &routeState{state: breakerClosed, leases: make(map[string]bool)}
		s.routes[key] = r
	}

	if r.state == breakerOpen && now.Before(r.cooldownUntil) {
		return deferred(ReasonCircuitOpen, r.cooldownUntil.Sub(now)), nil
	}
	if r.halfOpenProbeInFlight {
		return deferred(ReasonCircuitProbing, min(policy.BreakerCooldown, maxProbeRetryAfter)), nil
	}
	if len(r.leases) >= policy.MaxConcurrency {
		return deferred(ReasonConcurrencyLimited, concurrencyRetryAfter), nil
	}
	elapsed := now.Sub(r.windowStart)
	newWindow := elapsed >= rateLimitWindow
	if !newWindow && r.windowCount >= policy.RateLimitPerSec {
		// Concurrent callers can arrive with a now slightly before windowStart.
		return deferred(ReasonRateLimited, min(rateLimitWindow-elapsed, rateLimitWindow)), nil
	}

	// Admitted. Nothing above may change state, or a deferred caller could strand a probe.
	if newWindow {
		r.windowStart, r.windowCount = now, 0
	}
	r.windowCount++
	isProbe := r.state != breakerClosed
	if isProbe {
		r.state, r.halfOpenProbeInFlight = breakerHalfOpen, true
	}
	token := uuid.NewString()
	r.leases[token] = isProbe
	return AcquireOutcome{Allowed: true, LeaseToken: token}, nil
}

// Release implements BreakerStore. It ignores ctx so that shutdown cannot leak a slot.
func (s *MemoryBreakerStore) Release(_ context.Context, tenantID uuid.UUID, environment string,
	routeID uuid.UUID, leaseToken string, result ReleaseResult, policy RoutePolicy, now time.Time,
) error {
	if result < ReleaseSuccess || result > ReleaseAbort {
		return fmt.Errorf("%w: %d", ErrInvalidReleaseResult, result)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	r := s.routes[routeKey{tenantID, environment, routeID}]
	if r == nil {
		return ErrUnknownLease
	}
	isProbe, held := r.leases[leaseToken]
	if !held {
		return ErrUnknownLease
	}
	delete(r.leases, leaseToken)
	if isProbe {
		r.halfOpenProbeInFlight = false
	}
	if result == ReleaseAbort || (r.state != breakerClosed && !isProbe) {
		return nil
	}

	if result == ReleaseSuccess {
		r.state, r.consecutiveFailures = breakerClosed, 0
		return nil
	}
	r.consecutiveFailures++
	if isProbe || r.consecutiveFailures >= policy.BreakerFailureThreshold {
		r.state, r.cooldownUntil = breakerOpen, now.Add(policy.BreakerCooldown)
	}
	return nil
}

func deferred(reason string, retryAfter time.Duration) AcquireOutcome {
	return AcquireOutcome{Reason: reason, RetryAfter: retryAfter}
}

// ComputeDeferralDelay returns baseDelay plus a random jitter in [0, maxJitter], so deliveries
// deferred by one open circuit do not all wake together. A non-positive maxJitter adds nothing.
func ComputeDeferralDelay(baseDelay, maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return baseDelay
	}
	return baseDelay + rand.N(maxJitter+1) //nolint:gosec // G404: deferral jitter is not security sensitive.
}

// ComputeBackoff returns the delay before retrying after the given 1-based attempt:
// base * 2^(attempt-1) capped at maxDelay, then shortened by a random share of up to
// jitterFraction (clamped to 0..1). Jitter only shortens, so maxDelay is a hard cap and a
// zero jitterFraction is deterministic. A non-positive base or maxDelay yields 0.
func ComputeBackoff(attempt int, base, maxDelay time.Duration, jitterFraction float64) time.Duration {
	if base <= 0 || maxDelay <= 0 {
		return 0
	}
	delay := min(base, maxDelay)
	for i := 1; i < attempt && delay < maxDelay; i++ {
		if delay > maxDelay/2 { // doubling would pass the cap and could overflow
			delay = maxDelay
			break
		}
		delay *= 2
	}

	spread := delay
	if jitterFraction < 1 {
		spread = min(time.Duration(float64(delay)*jitterFraction), delay)
	}
	if spread > 0 {
		delay -= rand.N(spread) //nolint:gosec // G404: retry jitter is not security sensitive.
	}
	return delay
}
