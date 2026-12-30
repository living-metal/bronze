package delivery

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
)

// DefaultLeaseTTL bounds how long a crashed worker can hold a slot or probe. It must outlast
// the 90 s delivery job timeout, or a slow attempt would lose its lease while still sending.
const DefaultLeaseTTL = 2 * time.Minute

// PostgresBreakerStore is a BreakerStore shared by every worker on one database. A row lock on
// the route's breaker state serializes admissions, and leases expire if their worker crashes.
type PostgresBreakerStore struct {
	pool     *pgxpool.Pool
	leaseTTL time.Duration
}

var _ BreakerStore = (*PostgresBreakerStore)(nil)

// NewPostgresBreakerStore constructs a PostgresBreakerStore. A non-positive leaseTTL selects DefaultLeaseTTL.
func NewPostgresBreakerStore(pool *pgxpool.Pool, leaseTTL time.Duration) (*PostgresBreakerStore, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if leaseTTL <= 0 {
		leaseTTL = DefaultLeaseTTL
	}
	return &PostgresBreakerStore{pool: pool, leaseTTL: leaseTTL}, nil
}

// Acquire implements BreakerStore with the same decisions as MemoryBreakerStore, after
// dropping leases that expired at or before now.
func (s *PostgresBreakerStore) Acquire(ctx context.Context, tenantID uuid.UUID, environment string,
	routeID uuid.UUID, policy RoutePolicy, now time.Time,
) (AcquireOutcome, error) {
	if err := policy.Validate(); err != nil {
		return AcquireOutcome{}, err
	}

	var outcome AcquireOutcome
	tc := db.TenantContext{TenantID: tenantID, Environment: db.Environment(environment)}
	err := db.WithTenantTx(ctx, s.pool, tc, func(ctx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		st, err := q.UpsertAndLockRouteBreakerState(ctx, sqlcgen.UpsertAndLockRouteBreakerStateParams{
			TenantID: tenantID, Environment: environment, RouteID: routeID,
		})
		if err != nil {
			return fmt.Errorf("lock breaker state: %w", err)
		}
		active, err := q.PruneAndCountRouteBreakerLeases(ctx, sqlcgen.PruneAndCountRouteBreakerLeasesParams{
			TenantID: tenantID, Environment: environment, RouteID: routeID, Now: now,
		})
		if err != nil {
			return fmt.Errorf("count active leases: %w", err)
		}

		state := breakerState(st.State)
		if state == breakerOpen && st.CooldownUntil != nil && now.Before(*st.CooldownUntil) {
			outcome = deferred(ReasonCircuitOpen, st.CooldownUntil.Sub(now))
			return nil
		}
		if active.HasActiveProbe {
			outcome = deferred(ReasonCircuitProbing, min(policy.BreakerCooldown, maxProbeRetryAfter))
			return nil
		}
		if int(active.ActiveCount) >= policy.MaxConcurrency {
			outcome = deferred(ReasonConcurrencyLimited, concurrencyRetryAfter)
			return nil
		}
		elapsed := now.Sub(st.WindowStartedAt)
		// An unused window still carries the row's database default, which is not from the caller's clock.
		newWindow := st.WindowCount == 0 || elapsed >= rateLimitWindow
		if !newWindow && int(st.WindowCount) >= policy.RateLimitPerSec {
			outcome = deferred(ReasonRateLimited, min(rateLimitWindow-elapsed, rateLimitWindow))
			return nil
		}

		// Admitted. Nothing above may change breaker state, or a deferred caller could strand a probe.
		if newWindow {
			st.WindowStartedAt, st.WindowCount = now, 0
		}
		st.WindowCount++
		isProbe := state != breakerClosed
		if isProbe {
			st.State = string(breakerHalfOpen)
		}

		token, err := db.NewID()
		if err != nil {
			return err
		}
		if err := q.CommitRouteBreakerAcquire(ctx, sqlcgen.CommitRouteBreakerAcquireParams{
			TenantID:            tenantID,
			Environment:         environment,
			RouteID:             routeID,
			State:               st.State,
			ConsecutiveFailures: st.ConsecutiveFailures,
			CooldownUntil:       st.CooldownUntil,
			WindowStartedAt:     st.WindowStartedAt,
			WindowCount:         st.WindowCount,
			LeaseToken:          token,
			IsProbe:             isProbe,
			ExpiresAt:           now.Add(s.leaseTTL),
		}); err != nil {
			return fmt.Errorf("commit lease: %w", err)
		}
		outcome = AcquireOutcome{Allowed: true, LeaseToken: token.String()}
		return nil
	})
	if err != nil {
		return AcquireOutcome{}, fmt.Errorf("acquire route lease: %w", err)
	}
	return outcome, nil
}

// Release implements BreakerStore. Unlike MemoryBreakerStore it returns nil for a lease that is
// no longer held: another worker may have expired it, so the caller cannot treat that as a bug.
func (s *PostgresBreakerStore) Release(ctx context.Context, tenantID uuid.UUID, environment string,
	routeID uuid.UUID, leaseToken string, result ReleaseResult, policy RoutePolicy, now time.Time,
) error {
	if result < ReleaseSuccess || result > ReleaseAbort {
		return fmt.Errorf("%w: %d", ErrInvalidReleaseResult, result)
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	token, err := uuid.Parse(leaseToken)
	if err != nil {
		return fmt.Errorf("%w: malformed token", ErrUnknownLease)
	}

	tc := db.TenantContext{TenantID: tenantID, Environment: db.Environment(environment)}
	if err := db.WithTenantTx(ctx, s.pool, tc, func(ctx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		st, err := q.GetRouteBreakerStateForUpdate(ctx, sqlcgen.GetRouteBreakerStateForUpdateParams{
			TenantID: tenantID, Environment: environment, RouteID: routeID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // no attempt was ever admitted here, so the lease is not held
		}
		if err != nil {
			return fmt.Errorf("lock breaker state: %w", err)
		}
		lease, err := q.DeleteRouteBreakerLease(ctx, sqlcgen.DeleteRouteBreakerLeaseParams{
			TenantID: tenantID, Environment: environment, RouteID: routeID, LeaseToken: token,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("delete lease: %w", err)
		}

		// Only the probe decides a breaker that is not closed.
		if result == ReleaseAbort || (st.State != string(breakerClosed) && !lease.IsProbe) {
			return nil
		}
		if result == ReleaseSuccess {
			st.State, st.ConsecutiveFailures, st.CooldownUntil = string(breakerClosed), 0, nil
		} else {
			st.ConsecutiveFailures++
			if lease.IsProbe || int(st.ConsecutiveFailures) >= policy.BreakerFailureThreshold {
				cooldownUntil := now.Add(policy.BreakerCooldown)
				st.State, st.CooldownUntil = string(breakerOpen), &cooldownUntil
			}
		}
		if _, err := q.UpdateRouteBreakerState(ctx, sqlcgen.UpdateRouteBreakerStateParams{
			TenantID:            tenantID,
			Environment:         environment,
			RouteID:             routeID,
			State:               st.State,
			ConsecutiveFailures: st.ConsecutiveFailures,
			CooldownUntil:       st.CooldownUntil,
			WindowStartedAt:     st.WindowStartedAt,
			WindowCount:         st.WindowCount,
		}); err != nil {
			return fmt.Errorf("update breaker state: %w", err)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("release route lease: %w", err)
	}
	return nil
}
