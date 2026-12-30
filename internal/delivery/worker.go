package delivery

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/netguard"
	"github.com/living-metal/bronze/internal/queue"
)

// Persisted delivery_attempts.outcome values.
const (
	outcomeDelivered   = "delivered"
	outcomeFailed      = "failed"
	outcomeTimeout     = "timeout"
	outcomeSSRFBlocked = "ssrf_blocked"
	outcomeUncertain   = "uncertain"
)

const (
	userAgent       = "bronze/0.3.0"
	payloadModeRaw  = "raw"
	uncertainError  = "worker interrupted before delivery response was persisted; receiver outcome is unknown"
	uncertainReason = "uncertain outcome after max attempts"
	circuitReason   = "circuit_open_exhausted"

	defaultBaseBackoff = 2 * time.Second
	defaultMaxBackoff  = 5 * time.Minute
	backoffJitter      = 0.2

	defaultMaxCircuitDeferrals = 10
	defaultDeferralMaxJitter   = 30 * time.Second

	// Per-route deferral pacer bounds.
	minPaceStep        = time.Millisecond
	minProbePaceStep   = 50 * time.Millisecond
	minObservedLatency = 10 * time.Millisecond
	maxObservedLatency = time.Minute
	maxPacerRoutes     = 4096

	// Limits of the delivery_attempts CHECK constraints, in bytes.
	maxSnippetBytes = 4096
	maxErrorBytes   = 2048

	// persistTimeout bounds recording a response, even while the worker shuts down.
	persistTimeout = 15 * time.Second
	// liveAttemptGrace is how long past its HTTP timeout an in_flight attempt may still be running.
	liveAttemptGrace = persistTimeout + 5*time.Second
	releaseTimeout   = 5 * time.Second
)

// WorkerOptions configures a Worker. Zero values select the documented defaults.
type WorkerOptions struct {
	Breaker   BreakerStore      // default NewMemoryBreakerStore, which does not coordinate replicas
	Transport http.RoundTripper // default netguard.NewSafeTransport; a replacement must do its own SSRF checks
	Now       func() time.Time  // default time.Now

	BaseBackoff      time.Duration // default 2s
	MaxBackoff       time.Duration // default 5m
	MaxResponseBytes int64         // default and maximum 4096

	// PerRouteConcurrencyCap lowers every route's max_concurrency to at most this. 0 means no cap.
	PerRouteConcurrencyCap int
	// PerTenantConcurrencyCap limits how many deliveries one tenant may run concurrently across
	// all its routes inside this worker process. 0 means no cap.
	PerTenantConcurrencyCap int
	// MaxCircuitDeferrals is the open-circuit deferral that dead-letters a delivery instead, counted
	// over the delivery's whole life. Default 10.
	MaxCircuitDeferrals int
	// DeferralMaxJitter bounds the random delay added to every breaker or limit deferral. Default 30s.
	DeferralMaxJitter time.Duration
	// DisableDeferralJitter makes deferral delays exact, for tests.
	DisableDeferralJitter bool

	// BeforePersistHook is a test seam that runs after the receiver answered and before the result
	// is recorded. An error stops the attempt there, as a worker crash would.
	BeforePersistHook func(ctx context.Context, deliveryID uuid.UUID, attemptNumber int32, httpStatus int) error
}

type routePaceState struct {
	nextSlot   time.Time
	emaLatency time.Duration
}

// Worker sends planned deliveries. Each attempt is claimed in one transaction, sent outside any
// transaction and recorded in another, so a crash in between leaves a visible in_flight claim.
type Worker struct {
	pool    *pgxpool.Pool
	keyring *crypto.Keyring
	client  *http.Client // shared so connections are pooled
	opts    WorkerOptions

	paceMu         sync.Mutex
	pacer          map[routeKey]*routePaceState
	tenantInFlight map[uuid.UUID]int
}

// NewWorker constructs a Worker.
func NewWorker(pool *pgxpool.Pool, keyring *crypto.Keyring, opts WorkerOptions) (*Worker, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if keyring == nil {
		return nil, errors.New("keyring must not be nil")
	}
	if opts.Breaker == nil {
		opts.Breaker = NewMemoryBreakerStore()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = defaultBaseBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = defaultMaxBackoff
	}
	if opts.MaxResponseBytes <= 0 || opts.MaxResponseBytes > maxSnippetBytes {
		opts.MaxResponseBytes = maxSnippetBytes
	}
	if opts.MaxCircuitDeferrals <= 0 {
		opts.MaxCircuitDeferrals = defaultMaxCircuitDeferrals
	}
	if opts.DeferralMaxJitter <= 0 {
		opts.DeferralMaxJitter = defaultDeferralMaxJitter
	}
	if opts.DisableDeferralJitter {
		opts.DeferralMaxJitter = 0
	}
	return &Worker{
		pool:           pool,
		keyring:        keyring,
		client:         netguard.NewSafeHTTPClient(0, opts.Transport), // each request carries its route's own timeout
		opts:           opts,
		pacer:          make(map[routeKey]*routePaceState),
		tenantInFlight: make(map[uuid.UUID]int),
	}, nil
}

// admission is a delivery that may be attempted now, with the revision it was planned under.
type admission struct {
	route    sqlcgen.Route
	delivery sqlcgen.Delivery
	revision sqlcgen.RouteRevision
}

// claimedAttempt is a committed claim. delivery.AttemptCount is the claimed attempt's number.
type claimedAttempt struct {
	admission
	payload         []byte
	primarySecret   []byte
	secondarySecret []byte
	startedAt       time.Time
}

func (a *claimedAttempt) clearSecrets() {
	clear(a.primarySecret)
	clear(a.secondarySecret)
}

type attemptResult struct {
	outcome      string
	httpStatus   *int32
	snippet      string
	errorMessage string
}

// ExecuteDelivery makes at most one HTTP attempt for a planned delivery. It returns a River
// snooze when the delivery needs another run, and nil once it is delivered, dead-lettered or paused.
func (w *Worker) ExecuteDelivery(ctx context.Context, args queue.ExecuteDeliveryArgs) error {
	tc := db.TenantContext{TenantID: args.TenantID, Environment: db.Environment(args.Environment)}
	if err := tc.Validate(); err != nil {
		return river.JobCancel(fmt.Errorf("invalid delivery job: %w", err))
	}
	if args.RouteID == uuid.Nil || args.DeliveryID == uuid.Nil {
		return river.JobCancel(errors.New("delivery job missing required identifiers"))
	}

	var adm *admission
	if err := db.WithTenantTx(ctx, w.pool, tc, func(ctx context.Context, tx pgx.Tx) (err error) {
		adm, err = w.admit(ctx, sqlcgen.New(tx), args)
		return err
	}); err != nil || adm == nil {
		return err
	}

	// Ask the route breaker before claiming or taking a tenant slot, so a slow-route job that the
	// breaker turns away never holds a tenant slot while waiting on a postgres breaker lock.
	policy := w.routePolicy(&adm.route)
	lease, err := w.opts.Breaker.Acquire(ctx, args.TenantID, args.Environment, args.RouteID, policy, w.opts.Now())
	if err != nil {
		return err
	}
	if !lease.Allowed {
		return w.deferDelivery(ctx, tc, adm.delivery, policy, lease)
	}
	verdict := ReleaseAbort
	defer func() {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
		defer cancel()
		// The delivery result is already recorded, and a lost lease expires on its own.
		if relErr := w.opts.Breaker.Release(releaseCtx, args.TenantID, args.Environment, args.RouteID,
			lease.LeaseToken, verdict, policy, w.opts.Now()); relErr != nil {
			logging.FromContext(ctx).WarnContext(ctx, "release route lease failed",
				slog.String("route_id", args.RouteID.String()), slog.String("error", relErr.Error()))
		}
	}()
	if !w.acquireTenantSlot(args.TenantID) {
		// Aborting the route lease spends its per-second rate budget per the BreakerStore contract.
		return w.deferDelivery(ctx, tc, adm.delivery, policy, deferred(ReasonTenantConcurrencyLimited, concurrencyRetryAfter))
	}
	defer w.releaseTenantSlot(args.TenantID)

	var attempt claimedAttempt
	defer attempt.clearSecrets()
	claimed, err := w.claim(ctx, tc, args, &attempt)
	if err != nil || !claimed {
		return err
	}

	sendStart := time.Now()
	res := w.send(ctx, &attempt)
	w.recordRouteLatency(routeKey{tenantID: args.TenantID, environment: args.Environment, routeID: args.RouteID}, time.Since(sendStart))
	if ctxErr := ctx.Err(); ctxErr != nil && res.httpStatus == nil {
		// Shutdown cut the request short. Leave the claim, so the next run records it as uncertain.
		return fmt.Errorf("delivery %s attempt %d interrupted: %w", args.DeliveryID, attempt.delivery.AttemptCount, ctxErr)
	}
	if w.opts.BeforePersistHook != nil {
		status := 0
		if res.httpStatus != nil {
			status = int(*res.httpStatus)
		}
		if hookErr := w.opts.BeforePersistHook(ctx, args.DeliveryID, attempt.delivery.AttemptCount, status); hookErr != nil {
			return hookErr
		}
	}

	retryAfter, err := w.persist(ctx, tc, &attempt, res)
	if err != nil {
		return err
	}
	verdict = ReleaseFailure
	if res.outcome == outcomeDelivered {
		verdict = ReleaseSuccess
	}
	if retryAfter > 0 {
		return river.JobSnooze(retryAfter)
	}
	return nil
}

// routePolicy uses the live route, not the delivery's revision, so lowering a limit also protects
// the receiver from deliveries planned before the change.
func (w *Worker) routePolicy(route *sqlcgen.Route) RoutePolicy {
	policy := RoutePolicy{
		MaxConcurrency:          int(route.MaxConcurrency),
		RateLimitPerSec:         int(route.RateLimitPerSec),
		BreakerFailureThreshold: int(route.BreakerFailureThreshold),
		BreakerCooldown:         time.Duration(route.BreakerCooldownSeconds) * time.Second,
	}
	if w.opts.PerRouteConcurrencyCap > 0 {
		policy.MaxConcurrency = min(policy.MaxConcurrency, w.opts.PerRouteConcurrencyCap)
	}
	return policy
}

// admit locks the route and then the delivery, records an attempt a crashed worker left open, and
// decides whether the delivery may be attempted now. It returns nil when there is nothing to send.
func (w *Worker) admit(ctx context.Context, q *sqlcgen.Queries, args queue.ExecuteDeliveryArgs) (*admission, error) {
	// Route first, as pause and resume do: a concurrent resume must not miss a delivery paused here.
	// The lock is shared, so deliveries on one route do not wait for each other.
	route, err := q.GetRouteByIDForShare(ctx, args.RouteID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, river.JobCancel(fmt.Errorf("route %s not found in tenant scope", args.RouteID))
	}
	if err != nil {
		return nil, fmt.Errorf("lock route %s: %w", args.RouteID, err)
	}
	d, err := q.GetDeliveryForUpdate(ctx, args.DeliveryID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && d.RouteID != route.ID) {
		return nil, river.JobCancel(fmt.Errorf("delivery %s not found on route %s", args.DeliveryID, args.RouteID))
	}
	if err != nil {
		return nil, fmt.Errorf("lock delivery %s: %w", args.DeliveryID, err)
	}
	switch d.Status {
	case statusDelivered, statusDLQ, statusPaused: // resuming the route enqueues a new job
		return nil, nil
	}

	revision, err := q.GetRouteRevision(ctx, sqlcgen.GetRouteRevisionParams{
		TenantID: d.TenantID, Environment: d.Environment, RouteID: d.RouteID, Revision: d.RouteRevision,
	})
	if err != nil {
		return nil, fmt.Errorf("load route %s revision %d: %w", d.RouteID, d.RouteRevision, err)
	}

	now := w.opts.Now()
	uncertain := d.Status == statusInFlight
	if uncertain {
		startedAt := now
		if d.LastAttemptAt != nil {
			startedAt = *d.LastAttemptAt
		}
		// Pausing and resuming a route can leave two jobs for one delivery. Until the attempt must
		// have ended, the other job may still be sending it, so do not call it uncertain yet.
		if wait := startedAt.Add(routeTimeout(revision) + liveAttemptGrace).Sub(now); wait > 0 {
			return nil, river.JobSnooze(wait)
		}
		if err := insertAttempt(ctx, q, d, attemptResult{outcome: outcomeUncertain, errorMessage: uncertainError}, startedAt, now, 0); err != nil {
			return nil, err
		}
		d.LastStatusCode, d.LastError = nil, uncertainError
	}

	switch {
	case uncertain && d.AttemptCount >= d.MaxAttempts:
		return nil, escalate(ctx, q, d, uncertainReason, true)
	case route.Status != routeActive:
		return nil, pause(ctx, q, d, uncertain, cmp.Or(d.LastError, "route is "+route.Status))
	case d.AttemptCount >= d.MaxAttempts:
		return nil, escalate(ctx, q, d, "attempt budget exhausted: "+cmp.Or(d.LastError, "no recorded error"), false)
	case uncertain:
		// Leave in_flight now, or the next run would record the same attempt again.
		if err := snooze(ctx, q, d, now, true); err != nil {
			return nil, err
		}
	case d.Status == statusSnoozed && d.NextAttemptAt != nil && d.NextAttemptAt.After(now):
		return nil, river.JobSnooze(d.NextAttemptAt.Sub(now)) // a second job must not cut the backoff short
	}
	return &admission{route: route, delivery: d, revision: revision}, nil
}

// deferDelivery snoozes a delivery its route's breaker or limits turned away, using no attempt.
// Only an open circuit counts toward MaxCircuitDeferrals: a busy route or one waiting on a
// recovery probe is not dead-lettered.
func (w *Worker) deferDelivery(ctx context.Context, tc db.TenantContext, d sqlcgen.Delivery, policy RoutePolicy, lease AcquireOutcome) error {
	now := w.opts.Now()
	jitter := w.opts.DeferralMaxJitter
	baseDelay := lease.RetryAfter
	if lease.Reason != ReasonCircuitOpen {
		key := routeKey{tenantID: tc.TenantID, environment: string(tc.Environment), routeID: d.RouteID}
		if lease.Reason == ReasonTenantConcurrencyLimited {
			key = routeKey{tenantID: tc.TenantID}
		}
		baseDelay = w.paceDeferral(key, now, lease.RetryAfter, policy, lease.Reason)
		// Cap jitter on healthy busy routes so concurrency/rate deferrals spread smoothly without
		// adding multi-second circuit-open delays.
		jitter = min(jitter, lease.RetryAfter)
	}
	delay := ComputeDeferralDelay(baseDelay, jitter)
	done := false
	err := db.WithTenantTx(ctx, w.pool, tc, func(ctx context.Context, tx pgx.Tx) (err error) {
		q := sqlcgen.New(tx)
		if lease.Reason == ReasonCircuitOpen {
			done, err = w.deferCircuitOpen(ctx, q, d, now, delay)
			return err
		}
		d.LastError = lease.Reason
		return snooze(ctx, q, d, now.Add(delay), false)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // paused or taken over since it was admitted
	}
	if err != nil || done {
		return err
	}
	return river.JobSnooze(delay)
}

func (w *Worker) acquireTenantSlot(tenantID uuid.UUID) bool {
	if w.opts.PerTenantConcurrencyCap <= 0 {
		return true
	}
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	if w.tenantInFlight[tenantID] >= w.opts.PerTenantConcurrencyCap {
		return false
	}
	w.tenantInFlight[tenantID]++
	return true
}

func (w *Worker) releaseTenantSlot(tenantID uuid.UUID) {
	if w.opts.PerTenantConcurrencyCap <= 0 {
		return
	}
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	if n := w.tenantInFlight[tenantID]; n <= 1 {
		delete(w.tenantInFlight, tenantID)
	} else {
		w.tenantInFlight[tenantID] = n - 1
	}
}

func (w *Worker) recordRouteLatency(key routeKey, dur time.Duration) {
	dur = min(max(dur, minObservedLatency), maxObservedLatency)
	now := w.opts.Now()
	w.paceMu.Lock()
	defer w.paceMu.Unlock()
	w.recordLatencyLocked(key, dur, now)
	w.recordLatencyLocked(routeKey{tenantID: key.tenantID}, dur, now)
}

func (w *Worker) recordLatencyLocked(key routeKey, dur time.Duration, now time.Time) {
	st := w.pacer[key]
	if st == nil {
		w.prunePacerLocked(now)
		w.pacer[key] = &routePaceState{emaLatency: dur}
		return
	}
	if st.emaLatency <= 0 {
		st.emaLatency = dur
		return
	}
	st.emaLatency = (st.emaLatency*3 + dur) / 4
}

// paceDeferral spaces deferred jobs for one busy route (or tenant) across future slots at 4x its
// estimated drain rate: fast enough to keep healthy routes fed without leaving gaps, while
// preventing a large slow backlog from spinning worker slots and starving other tenants.
func (w *Worker) paceDeferral(key routeKey, now time.Time, baseDelay time.Duration, policy RoutePolicy, reason string) time.Duration {
	rateStep := time.Second / time.Duration(max(policy.RateLimitPerSec, 1))

	w.paceMu.Lock()
	st := w.pacer[key]
	if st == nil {
		w.prunePacerLocked(now)
		st = &routePaceState{}
		w.pacer[key] = st
	}
	latency := st.emaLatency
	if latency <= 0 {
		latency = concurrencyRetryAfter
	}
	var step time.Duration
	switch reason {
	case ReasonRateLimited:
		step = max(rateStep/4, minPaceStep)
	case ReasonCircuitProbing:
		concStep := latency / time.Duration(max(policy.MaxConcurrency, 1))
		step = max(concStep/4, rateStep/4, minProbePaceStep)
	case ReasonTenantConcurrencyLimited:
		concCap := max(w.opts.PerTenantConcurrencyCap, 1)
		concStep := latency / time.Duration(concCap)
		step = max(concStep/4, minPaceStep)
	default:
		concStep := latency / time.Duration(max(policy.MaxConcurrency, 1))
		step = max(max(concStep, rateStep)/4, minPaceStep)
	}

	floor := now.Add(baseDelay)
	horizon := now.Add(max(w.opts.MaxBackoff, baseDelay))
	slot := floor
	if !st.nextSlot.IsZero() && st.nextSlot.Add(step).After(slot) {
		slot = st.nextSlot.Add(step)
	}
	if slot.After(horizon) {
		slot = floor
	}
	st.nextSlot = slot
	w.paceMu.Unlock()

	return slot.Sub(now)
}

func (w *Worker) prunePacerLocked(now time.Time) {
	if len(w.pacer) < maxPacerRoutes {
		return
	}
	for k, st := range w.pacer {
		if st.nextSlot.IsZero() || !st.nextSlot.After(now) {
			delete(w.pacer, k)
		}
	}
}

// deferCircuitOpen counts one open-circuit deferral of the admitted delivery. It reports true when
// the delivery was paused or dead-lettered instead, so its job is finished.
func (w *Worker) deferCircuitOpen(ctx context.Context, q *sqlcgen.Queries, admitted sqlcgen.Delivery, now time.Time, delay time.Duration) (done bool, err error) {
	route, err := q.GetRouteByIDForShare(ctx, admitted.RouteID) // before the delivery, as in admit
	if err != nil {
		return false, fmt.Errorf("lock route %s: %w", admitted.RouteID, err)
	}
	d, err := q.GetDeliveryForUpdate(ctx, admitted.ID)
	if err != nil {
		return false, fmt.Errorf("lock delivery %s: %w", admitted.ID, err)
	}
	if d.AttemptCount != admitted.AttemptCount || d.CircuitDeferralCount != admitted.CircuitDeferralCount {
		return true, nil // another job claimed or deferred it since it was admitted
	}
	switch d.Status {
	case statusDelivered, statusDLQ, statusPaused:
		return true, nil
	}

	d.LastError = ReasonCircuitOpen
	switch {
	case route.Status != routeActive:
		return true, pause(ctx, q, d, false, "route is "+route.Status)
	case int(d.CircuitDeferralCount)+1 >= w.opts.MaxCircuitDeferrals:
		return true, escalate(ctx, q, d, circuitReason, false)
	}
	if _, err := q.DeferDeliveryCircuitOpen(ctx, sqlcgen.DeferDeliveryCircuitOpenParams{
		ID: d.ID, ExpectedAttemptCount: d.AttemptCount, NextAttemptAt: now.Add(delay), LastError: d.LastError,
	}); err != nil {
		return false, fmt.Errorf("defer delivery %s: %w", d.ID, err)
	}
	return false, nil
}

// claim checks the delivery again, prepares its request and commits the next attempt number.
// It reports false when another job or a pause got there first.
func (w *Worker) claim(ctx context.Context, tc db.TenantContext, args queue.ExecuteDeliveryArgs, a *claimedAttempt) (bool, error) {
	claimed := false
	err := db.WithTenantTx(ctx, w.pool, tc, func(ctx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		adm, err := w.admit(ctx, q, args)
		if err != nil || adm == nil {
			return err
		}
		a.admission = *adm
		if a.payload, err = loadPayload(ctx, q, adm); err != nil {
			return err
		}

		route := &adm.route
		if a.primarySecret, err = w.decryptSecret(route, route.KeyVersion, route.SigningSecretCiphertext); err != nil {
			return err
		}
		if route.SecondaryKeyVersion != nil {
			if a.secondarySecret, err = w.decryptSecret(route, *route.SecondaryKeyVersion, route.SecondarySecretCiphertext); err != nil {
				return err
			}
		}

		a.startedAt = w.opts.Now()
		row, err := q.ClaimDeliveryAttempt(ctx, sqlcgen.ClaimDeliveryAttemptParams{
			ID:                   adm.delivery.ID,
			ExpectedAttemptCount: adm.delivery.AttemptCount,
			LastAttemptAt:        a.startedAt,
			LastError:            adm.delivery.LastError,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim delivery %s: %w", adm.delivery.ID, err)
		}
		a.delivery.AttemptCount = row.AttemptCount
		claimed = true
		return nil
	})
	return claimed, err
}

func (w *Worker) decryptSecret(route *sqlcgen.Route, keyVersion int32, ciphertext []byte) ([]byte, error) {
	secret, err := w.keyring.Decrypt(keyVersion, ciphertext,
		crypto.RouteSecretAAD(route.TenantID, route.Environment, route.ID, keyVersion))
	if err != nil {
		return nil, fmt.Errorf("decrypt route %s signing secret: %w", route.ID, err)
	}
	return secret, nil
}

// canonicalPayload is the body sent in canonical mode. Its fields come from an immutable row and
// marshal in a fixed order, so every attempt and replay of an event sends the same bytes.
type canonicalPayload struct {
	ID                uuid.UUID       `json:"id"`
	TenantID          uuid.UUID       `json:"tenant_id"`
	Environment       string          `json:"environment"`
	Provider          string          `json:"provider"`
	ProviderEventType string          `json:"provider_event_type"`
	ExternalEventID   string          `json:"external_event_id"`
	EventType         string          `json:"event_type"`
	ExternalObjectID  string          `json:"external_object_id"`
	OccurredAt        time.Time       `json:"occurred_at"`
	Data              json.RawMessage `json:"data"`
	Metadata          json.RawMessage `json:"metadata"`
}

func loadPayload(ctx context.Context, q *sqlcgen.Queries, adm *admission) ([]byte, error) {
	d := &adm.delivery
	if adm.revision.PayloadMode == payloadModeRaw {
		raw, err := q.GetRawEventByKey(ctx, sqlcgen.GetRawEventByKeyParams{CreatedAt: d.RawEventCreatedAt, ID: d.RawEventID})
		if err != nil {
			return nil, fmt.Errorf("load raw event %s: %w", d.RawEventID, err)
		}
		return raw.Payload, nil
	}
	e, err := q.GetCanonicalEventByID(ctx, d.CanonicalEventID)
	if err != nil {
		return nil, fmt.Errorf("load canonical event %s: %w", d.CanonicalEventID, err)
	}
	body, err := json.Marshal(canonicalPayload{
		ID:                e.ID,
		TenantID:          e.TenantID,
		Environment:       e.Environment,
		Provider:          e.Provider,
		ProviderEventType: e.ProviderEventType,
		ExternalEventID:   e.ExternalEventID,
		EventType:         e.EventType,
		ExternalObjectID:  e.ExternalObjectID,
		OccurredAt:        e.OccurredAt.UTC(),
		Data:              e.Data,
		Metadata:          e.Metadata,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal canonical event %s: %w", e.ID, err)
	}
	return body, nil
}

// send makes the HTTP request and classifies its outcome. It never touches the database.
func (w *Worker) send(ctx context.Context, a *claimedAttempt) attemptResult {
	ctx, cancel := context.WithTimeout(ctx, routeTimeout(a.revision))
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.revision.DestinationUrl, bytes.NewReader(a.payload))
	if err != nil {
		return attemptResult{outcome: outcomeFailed, errorMessage: "build request: " + requestError(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if err = ApplyOutboundHeaders(req.Header, a.delivery.ID, a.delivery.IdempotencyKey, a.startedAt,
		a.payload, a.primarySecret, a.secondarySecret); err != nil {
		return attemptResult{outcome: outcomeFailed, errorMessage: "sign request: " + err.Error()}
	}

	resp, err := w.client.Do(req)
	if err != nil {
		rawErr := stripURLError(err)
		res := attemptResult{outcome: outcomeFailed, errorMessage: requestError(err)}
		var netErr net.Error
		switch {
		case errors.Is(err, netguard.ErrSSRFBlocked):
			// The dial error names the resolved internal address, which tenants must not learn.
			logging.FromContext(ctx).WarnContext(ctx, "delivery destination blocked by SSRF policy",
				slog.String("tenant_id", a.delivery.TenantID.String()),
				slog.String("route_id", a.delivery.RouteID.String()),
				slog.String("delivery_id", a.delivery.ID.String()),
				slog.String("error", rawErr))
			res.outcome, res.errorMessage = outcomeSSRFBlocked, netguard.ErrSSRFBlocked.Error()
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
			logging.FromContext(ctx).DebugContext(ctx, "delivery attempt timed out",
				slog.String("tenant_id", a.delivery.TenantID.String()),
				slog.String("route_id", a.delivery.RouteID.String()),
				slog.String("delivery_id", a.delivery.ID.String()),
				slog.String("error", rawErr))
			res.outcome = outcomeTimeout
		default:
			logging.FromContext(ctx).DebugContext(ctx, "delivery attempt transport error",
				slog.String("tenant_id", a.delivery.TenantID.String()),
				slog.String("route_id", a.delivery.RouteID.String()),
				slog.String("delivery_id", a.delivery.ID.String()),
				slog.String("error", rawErr))
		}
		return res
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			logging.FromContext(ctx).DebugContext(ctx, "close delivery response body", slog.String("error", closeErr.Error()))
		}
	}()

	status := int32(resp.StatusCode) //nolint:gosec // G115: net/http parses a three-digit status code.
	res := attemptResult{outcome: outcomeDelivered, httpStatus: &status}
	if status < 200 || status > 299 {
		res.outcome = outcomeFailed
		res.errorMessage = fmt.Sprintf("receiver returned HTTP %d", status)
	}
	// The status line already decided the outcome, so an unreadable body is only noted.
	snippet, err := netguard.ReadBoundedSnippet(resp.Body, w.opts.MaxResponseBytes)
	res.snippet = snippet
	if err != nil {
		logging.FromContext(ctx).DebugContext(ctx, "read delivery response body error",
			slog.String("tenant_id", a.delivery.TenantID.String()),
			slog.String("route_id", a.delivery.RouteID.String()),
			slog.String("delivery_id", a.delivery.ID.String()),
			slog.String("error", stripURLError(err)))
		res.errorMessage = strings.TrimPrefix(res.errorMessage+"; "+requestError(err), "; ")
	}
	return res
}

// persist records the attempt and moves the delivery on in one transaction. A positive duration
// asks for another run after that delay.
func (w *Worker) persist(ctx context.Context, tc db.TenantContext, a *claimedAttempt, res attemptResult) (time.Duration, error) {
	// The receiver already answered, so record that even if the worker is shutting down.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), persistTimeout)
	defer cancel()

	d := a.delivery
	d.LastStatusCode, d.LastError = res.httpStatus, sanitizeError(res.errorMessage)
	completedAt := w.opts.Now()

	var retryAfter time.Duration
	err := db.WithTenantTx(ctx, w.pool, tc, func(ctx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		routeStatus := routeActive
		if res.outcome != outcomeDelivered { // only a failure may pause, which needs the route lock first
			route, err := q.GetRouteByIDForShare(ctx, d.RouteID)
			if err != nil {
				return fmt.Errorf("lock route %s: %w", d.RouteID, err)
			}
			routeStatus = route.Status
		}
		if err := insertAttempt(ctx, q, d, res, a.startedAt, completedAt, max(completedAt.Sub(a.startedAt), 0)); err != nil {
			return err
		}

		switch {
		case res.outcome == outcomeDelivered:
			if _, err := q.CompleteDeliveryDelivered(ctx, sqlcgen.CompleteDeliveryDeliveredParams{
				ID: d.ID, ExpectedAttemptCount: d.AttemptCount, DeliveredAt: completedAt, LastStatusCode: *res.httpStatus,
			}); err != nil {
				return fmt.Errorf("complete delivery %s: %w", d.ID, err)
			}
			return nil
		case d.AttemptCount >= d.MaxAttempts:
			return escalate(ctx, q, d, "attempt budget exhausted: "+d.LastError, false)
		case routeStatus != routeActive:
			return pause(ctx, q, d, false, d.LastError)
		default:
			retryAfter = ComputeBackoff(int(d.AttemptCount), w.opts.BaseBackoff, w.opts.MaxBackoff, backoffJitter)
			return snooze(ctx, q, d, completedAt.Add(retryAfter), false)
		}
	})
	if err != nil {
		return 0, fmt.Errorf("record delivery %s attempt %d: %w", d.ID, d.AttemptCount, err)
	}
	return retryAfter, nil
}

// insertAttempt appends the immutable record of attempt number d.AttemptCount.
func insertAttempt(ctx context.Context, q *sqlcgen.Queries, d sqlcgen.Delivery, res attemptResult, startedAt, completedAt time.Time, duration time.Duration) error {
	id, err := db.NewID()
	if err != nil {
		return err
	}
	if _, err := q.InsertDeliveryAttempt(ctx, sqlcgen.InsertDeliveryAttemptParams{
		ID:              id,
		TenantID:        d.TenantID,
		Environment:     d.Environment,
		DeliveryID:      d.ID,
		RouteID:         d.RouteID,
		RouteRevision:   d.RouteRevision,
		AttemptNumber:   d.AttemptCount,
		Outcome:         res.outcome,
		HttpStatus:      res.httpStatus,
		ResponseSnippet: res.snippet,
		ErrorMessage:    sanitizeError(res.errorMessage),
		DurationMs:      int32(min(duration.Milliseconds(), int64(time.Hour/time.Millisecond))), //nolint:gosec // G115: capped at one hour.
		StartedAt:       startedAt,
		CompletedAt:     completedAt,
	}); err != nil {
		return fmt.Errorf("insert delivery attempt %d: %w", d.AttemptCount, err)
	}
	return nil
}

// The transitions below write d's last status code and error, and fail with pgx.ErrNoRows when
// another worker already moved the delivery on.

func snooze(ctx context.Context, q *sqlcgen.Queries, d sqlcgen.Delivery, until time.Time, markUncertain bool) error {
	if _, err := q.SnoozeDelivery(ctx, sqlcgen.SnoozeDeliveryParams{
		ID: d.ID, ExpectedAttemptCount: d.AttemptCount, NextAttemptAt: until,
		MarkUncertain: markUncertain, LastStatusCode: d.LastStatusCode, LastError: d.LastError,
	}); err != nil {
		return fmt.Errorf("snooze delivery %s: %w", d.ID, err)
	}
	return nil
}

func pause(ctx context.Context, q *sqlcgen.Queries, d sqlcgen.Delivery, markUncertain bool, reason string) error {
	if _, err := q.PauseDelivery(ctx, sqlcgen.PauseDeliveryParams{
		ID: d.ID, ExpectedAttemptCount: d.AttemptCount,
		MarkUncertain: markUncertain, LastStatusCode: d.LastStatusCode, LastError: reason,
	}); err != nil {
		return fmt.Errorf("pause delivery %s: %w", d.ID, err)
	}
	return nil
}

// escalate dead-letters a delivery and opens its DLQ entry in the same transaction.
func escalate(ctx context.Context, q *sqlcgen.Queries, d sqlcgen.Delivery, reason string, markUncertain bool) error {
	if _, err := q.EscalateDeliveryToDLQ(ctx, sqlcgen.EscalateDeliveryToDLQParams{
		ID: d.ID, ExpectedAttemptCount: d.AttemptCount,
		MarkUncertain: markUncertain, LastStatusCode: d.LastStatusCode, LastError: d.LastError,
	}); err != nil {
		return fmt.Errorf("escalate delivery %s: %w", d.ID, err)
	}
	id, err := db.NewID()
	if err != nil {
		return err
	}
	if _, err := q.InsertDLQEntryIfNotExists(ctx, sqlcgen.InsertDLQEntryIfNotExistsParams{
		ID:               id,
		TenantID:         d.TenantID,
		Environment:      d.Environment,
		DeliveryID:       d.ID,
		RouteID:          d.RouteID,
		CanonicalEventID: d.CanonicalEventID,
		FailureReason:    reason,
		LastHttpStatus:   d.LastStatusCode,
		AttemptCount:     d.AttemptCount,
	}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("insert dlq entry for delivery %s: %w", d.ID, err)
	}
	return nil
}

func routeTimeout(revision sqlcgen.RouteRevision) time.Duration {
	return time.Duration(revision.TimeoutMs) * time.Millisecond
}

// stripURLError drops the URL that net/http puts in its errors, since its query may hold a token.
func stripURLError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return err.Error()
}

// requestError strips the URL and internal network addresses (DNS resolvers, local sockets and
// resolved IPs) before recording an error message that tenants can read.
func requestError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "dns lookup timed out"
		}
		return "dns lookup failed"
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		if addrErr.Err != "" {
			return addrErr.Err
		}
		return "invalid network address"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		for opErr.Err != nil {
			var nested *net.OpError
			if !errors.As(opErr.Err, &nested) {
				break
			}
			opErr = nested
		}
		if opErr.Err != nil {
			msg := opErr.Err.Error()
			if opErr.Op != "" && !strings.HasPrefix(msg, opErr.Op+":") {
				return opErr.Op + ": " + msg
			}
			return msg
		}
		if opErr.Op != "" {
			return opErr.Op + " failed"
		}
		return "network operation failed"
	}
	return err.Error()
}

// sanitizeError makes s fit the error_message column: valid UTF-8, no NUL, at most maxErrorBytes.
func sanitizeError(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	if len(s) <= maxErrorBytes {
		return s
	}
	cut := maxErrorBytes
	for !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
