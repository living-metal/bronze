package ingest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/ratelimit"
)

var (
	// ErrSourcePaused indicates the source exists but is currently paused by an operator.
	// Inbound HTTP handlers reply 503 Service Unavailable with Retry-After so providers retry safely.
	ErrSourcePaused = errors.New("webhook source is paused")
	// ErrStaleSourceRevision indicates the cached source revision changed in PostgreSQL
	// before acceptance committed, requiring a fresh load and signature re-verification.
	ErrStaleSourceRevision = errors.New("webhook source revision is stale")
	// ErrSourceRefreshThrottled indicates signature verification failed against a cached
	// source while its refresh cooldown was active, so secret freshness could not be
	// confirmed. Inbound HTTP handlers return a retryable 503 Retry-After instead of a
	// permanent 401 that could break legitimate secret rotations.
	ErrSourceRefreshThrottled = errors.New("webhook source refresh temporarily throttled")
	// ErrSourceRefreshFailed indicates signature verification failed against a cached
	// source and refreshing the latest secret from storage or decryption failed transiently.
	// Inbound HTTP handlers return a retryable 503 Retry-After so legitimately rotated
	// webhooks are never rejected with a permanent 401.
	ErrSourceRefreshFailed = errors.New("webhook source secret refresh unavailable")
)

// RateLimitError reports that a tenant is over its webhook limit.
type RateLimitError struct{ RetryAfter time.Duration }

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("tenant webhook rate limit exceeded; retry after %s", e.RetryAfter)
}

// JobInserter is the minimal transactional River enqueue interface satisfied by *river.Client[pgx.Tx].
type JobInserter interface {
	InsertTx(ctx context.Context, tx pgx.Tx, args river.JobArgs, opts *river.InsertOpts) (*rivertype.JobInsertResult, error)
}

// Store persists a verified inbound webhook atomically inside a tenant-scoped transaction.
type Store interface {
	PersistWebhook(ctx context.Context, params PersistParams) (PersistResult, error)
}

// SourceRevision captures the cached source metadata checked inside the acceptance
// transaction so paused/disabled sources, suspended tenants and rotated secrets take
// effect immediately rather than waiting for cache TTL expiration.
type SourceRevision struct {
	UpdatedAt           time.Time
	KeyVersion          int32
	SecondaryKeyVersion *int32
	ReplayWindowSeconds int32
}

// PersistParams captures verified webhook inputs for single-transaction storage.
type PersistParams struct {
	TenantContext     db.TenantContext
	SourceID          uuid.UUID
	ExpectedRevision  SourceRevision
	ExternalEventID   string
	Provider          string
	ProviderEventType string
	ScrubbedHeaders   []byte
	RawBody           []byte
	PayloadSHA256     []byte
	ContentType       string
	RequestID         string
}

// PersistResult reports whether the event was newly accepted or deduplicated.
type PersistResult struct {
	Duplicate  bool
	RawEventID uuid.UUID
}

// PostgresStore executes atomic source eligibility check + raw_event_dedup +
// raw_events + river.InsertTx inside db.WithTenantTx.
type PostgresStore struct {
	pool        *pgxpool.Pool
	riverClient JobInserter
	now         func() time.Time
}

// NewPostgresStore constructs a transactional Postgres + River webhook store.
func NewPostgresStore(pool *pgxpool.Pool, riverClient JobInserter) (*PostgresStore, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if riverClient == nil {
		return nil, errors.New("river client must not be nil")
	}
	return &PostgresStore{
		pool:        pool,
		riverClient: riverClient,
		now:         time.Now,
	}, nil
}

// PersistWebhook runs SET LOCAL RLS context -> live source/tenant eligibility & revision check ->
// raw_event_dedup -> raw_events -> riverClient.InsertTx inside one atomic pgx.Tx.
func (s *PostgresStore) PersistWebhook(ctx context.Context, params PersistParams) (PersistResult, error) {
	rawEventID, err := db.NewID()
	if err != nil {
		return PersistResult{}, err
	}
	createdAt := s.now().UTC()

	var result PersistResult
	if err := db.WithTenantTx(ctx, s.pool, params.TenantContext, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		// Acquire transaction-scoped FOR SHARE locks in parent -> child order (tenants, then sources)
		// so concurrent tenant suspension, source pause/disable or secret revocation cannot commit
		// between eligibility verification and receipt acceptance.
		tenantStatus, tenantErr := q.LockTenantForIngest(txCtx)
		if tenantErr != nil {
			if errors.Is(tenantErr, pgx.ErrNoRows) {
				return ErrSourceNotFound
			}
			return fmt.Errorf("lock tenant for ingest: %w", tenantErr)
		}
		if tenantStatus != "active" {
			return ErrSourceNotFound
		}

		liveSource, checkErr := q.CheckSourceForIngest(txCtx, params.SourceID)
		if checkErr != nil {
			if errors.Is(checkErr, pgx.ErrNoRows) {
				return ErrSourceNotFound
			}
			return fmt.Errorf("check source eligibility: %w", checkErr)
		}
		if liveSource.Status == "disabled" {
			return ErrSourceNotFound
		}
		if liveSource.Status == "paused" {
			return ErrSourcePaused
		}
		if liveSource.Status != "active" {
			return ErrSourceNotFound
		}
		if !revisionMatches(liveSource, params.ExpectedRevision) {
			return ErrStaleSourceRevision
		}

		_, dedupErr := q.InsertRawEventDedup(txCtx, sqlcgen.InsertRawEventDedupParams{
			TenantID:        params.TenantContext.TenantID,
			Environment:     string(params.TenantContext.Environment),
			SourceID:        params.SourceID,
			ExternalEventID: params.ExternalEventID,
			RawEventID:      rawEventID,
		})
		if dedupErr != nil {
			if errors.Is(dedupErr, pgx.ErrNoRows) {
				result = PersistResult{Duplicate: true}
				return nil
			}
			return fmt.Errorf("insert raw_event_dedup: %w", dedupErr)
		}

		if _, rawErr := q.InsertRawEvent(txCtx, sqlcgen.InsertRawEventParams{
			ID:                rawEventID,
			CreatedAt:         createdAt,
			TenantID:          params.TenantContext.TenantID,
			Environment:       string(params.TenantContext.Environment),
			SourceID:          params.SourceID,
			ExternalEventID:   params.ExternalEventID,
			Provider:          params.Provider,
			ProviderEventType: params.ProviderEventType,
			Headers:           params.ScrubbedHeaders,
			Payload:           params.RawBody,
			PayloadSha256:     params.PayloadSHA256,
			ContentType:       params.ContentType,
			RequestID:         params.RequestID,
		}); rawErr != nil {
			return fmt.Errorf("insert raw_events: %w", rawErr)
		}

		if _, jobErr := s.riverClient.InsertTx(txCtx, tx, queue.NormalizeRawEventArgs{
			TenantID:          params.TenantContext.TenantID,
			Environment:       string(params.TenantContext.Environment),
			SourceID:          params.SourceID,
			RawEventID:        rawEventID,
			RawEventCreatedAt: createdAt,
			Provider:          params.Provider,
			RequestID:         params.RequestID,
		}, nil); jobErr != nil {
			return fmt.Errorf("enqueue normalize_raw_event job: %w", jobErr)
		}

		result = PersistResult{
			Duplicate:  false,
			RawEventID: rawEventID,
		}
		return nil
	}); err != nil {
		return PersistResult{}, err
	}

	return result, nil
}

func revisionMatches(live sqlcgen.CheckSourceForIngestRow, expected SourceRevision) bool {
	if expected.UpdatedAt.IsZero() {
		return true
	}
	if !live.UpdatedAt.Equal(expected.UpdatedAt) {
		return false
	}
	if live.KeyVersion != expected.KeyVersion || live.ReplayWindowSeconds != expected.ReplayWindowSeconds {
		return false
	}
	return int32PtrEqual(live.SecondaryKeyVersion, expected.SecondaryKeyVersion)
}

func int32PtrEqual(a, b *int32) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// Result is returned by Service.Ingest for accepted (202) and duplicate (200) webhooks.
type Result struct {
	Duplicate       bool      `json:"-"`
	Status          string    `json:"status" enum:"accepted,duplicate" doc:"Ingestion outcome (accepted for new events, duplicate for idempotent replays)."`
	SourceID        uuid.UUID `json:"source_id" format:"uuid" doc:"Source UUID that received the webhook."`
	ExternalEventID string    `json:"external_event_id" doc:"Provider-supplied idempotency event identifier."`
	RawEventID      string    `json:"raw_event_id,omitempty" format:"uuid" doc:"Persisted UUIDv7 raw_events identifier (present on 202 Accepted)."`
}

// Service coordinates cached source lookup, constant-time signature verification,
// rate-limited refresh on rotation mismatch, live DB revision enforcement and
// single-tx zero-drop persistence.
type Service struct {
	cache    *SourceCache
	store    Store
	registry *adapter.Registry
	limiter  *ratelimit.TenantLimiter
	now      func() time.Time
}

// NewService constructs an ingestion Service from a SourceCache and Store, using the
// adapter registry configured in SourceCacheOptions.
func NewService(cache *SourceCache, store Store, now func() time.Time) (*Service, error) {
	if cache == nil {
		return nil, errors.New("source cache must not be nil")
	}
	if store == nil {
		return nil, errors.New("ingest store must not be nil")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{
		cache:    cache,
		store:    store,
		registry: cache.registry,
		now:      now,
	}, nil
}

// NewPostgresService wires a complete Postgres + River + Keyring ingestion Service.
func NewPostgresService(
	pool *pgxpool.Pool,
	riverClient JobInserter,
	keyring *crypto.Keyring,
	cacheOpts SourceCacheOptions,
) (*Service, error) {
	store, err := NewPostgresStore(pool, riverClient)
	if err != nil {
		return nil, err
	}
	if cacheOpts.Now != nil {
		store.now = cacheOpts.Now
	}

	resolver := func(ctx context.Context, sourceID uuid.UUID) (db.SourceContext, error) {
		return db.ResolveSourceContext(ctx, pool, sourceID)
	}
	cache, err := NewSourceCache(resolver, keyring, cacheOpts)
	if err != nil {
		return nil, err
	}

	return NewService(cache, store, cacheOpts.Now)
}

// StartCachePruner launches periodic background eviction of expired cached signing secrets.
func (s *Service) StartCachePruner(ctx context.Context, interval time.Duration) func() {
	return s.cache.StartBackgroundPruner(ctx, interval)
}

// SetTenantLimiter limits signed webhooks per tenant and environment. Call it before serving. Nil means no limit.
func (s *Service) SetTenantLimiter(l *ratelimit.TenantLimiter) {
	s.limiter = l
}

// Ingest verifies and atomically persists a raw webhook delivery.
func (s *Service) Ingest(ctx context.Context, sourceID uuid.UUID, headers http.Header, rawBody []byte) (Result, error) {
	if sourceID == uuid.Nil {
		return Result{}, ErrSourceNotFound
	}
	if len(rawBody) == 0 {
		return Result{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}

	cached, fromCache, err := s.cache.Get(ctx, sourceID)
	if err != nil {
		return Result{}, err
	}
	if cached.Context.Status == "paused" {
		return Result{}, ErrSourcePaused
	}

	now := s.now()
	verifyErr := s.verifyAgainstSource(ctx, cached, headers, rawBody, now)
	if errors.Is(verifyErr, ErrInvalidSignature) && fromCache {
		refreshed, didRefresh, refreshErr := s.cache.RefreshIfAllowed(ctx, sourceID, cached.Generation)
		if refreshErr != nil {
			if errors.Is(refreshErr, ErrSourceNotFound) {
				return Result{}, ErrSourceNotFound
			}
			if errors.Is(refreshErr, context.Canceled) || errors.Is(refreshErr, context.DeadlineExceeded) {
				return Result{}, refreshErr
			}
			logging.FromContext(ctx).Warn("source secret refresh failed on signature mismatch",
				slog.String("source_id", sourceID.String()),
				slog.String("error", refreshErr.Error()),
			)
			return Result{}, fmt.Errorf("%w: %w", ErrSourceRefreshFailed, refreshErr)
		}
		if !didRefresh {
			return Result{}, ErrSourceRefreshThrottled
		}
		cached = refreshed
		if cached.Context.Status == "paused" {
			return Result{}, ErrSourcePaused
		}
		fromCache = false
		verifyErr = s.verifyAgainstSource(ctx, cached, headers, rawBody, now)
	}
	if errors.Is(verifyErr, ErrTimestampExpired) && fromCache {
		// The signature is valid, but the cached replay window may be out of date.
		cached, verifyErr = s.reloadAndVerify(ctx, cached, headers, rawBody)
		fromCache = false
	}
	if verifyErr != nil {
		return Result{}, verifyErr
	}

	// Checked after the signature, so forged webhooks cannot use up a tenant's limit.
	if retryAfter, ok := s.limiter.Allow(cached.Context.TenantContext(), s.now()); !ok {
		return Result{}, &RateLimitError{RetryAfter: retryAfter}
	}

	scrubbedHeaders, err := ScrubHeaders(headers)
	if err != nil {
		return Result{}, err
	}
	digest := sha256.Sum256(rawBody)
	contentType := SanitizeContentType(headers.Get("Content-Type"))
	requestID := logging.RequestIDFromContext(ctx)

	for attempt := range 2 {
		meta, metaErr := s.extractMetadata(ctx, cached, headers, rawBody)
		if metaErr != nil {
			if !fromCache {
				return Result{}, metaErr
			}
			// The cached mapping may be out of date.
			if cached, err = s.reloadAndVerify(ctx, cached, headers, rawBody); err != nil {
				return Result{}, err
			}
			fromCache = false
			continue
		}

		persisted, persistErr := s.store.PersistWebhook(ctx, PersistParams{
			TenantContext: cached.Context.TenantContext(),
			SourceID:      cached.Context.SourceID,
			ExpectedRevision: SourceRevision{
				UpdatedAt:           cached.Context.UpdatedAt,
				KeyVersion:          cached.Context.KeyVersion,
				SecondaryKeyVersion: cached.Context.SecondaryKeyVersion,
				ReplayWindowSeconds: cached.Context.ReplayWindowSeconds,
			},
			ExternalEventID:   meta.ExternalEventID,
			Provider:          cached.Context.Provider,
			ProviderEventType: meta.ProviderEventType,
			ScrubbedHeaders:   scrubbedHeaders,
			RawBody:           rawBody,
			PayloadSHA256:     digest[:],
			ContentType:       contentType,
			RequestID:         requestID,
		})
		if persistErr == nil {
			if persisted.Duplicate {
				return Result{
					Duplicate:       true,
					Status:          "duplicate",
					SourceID:        cached.Context.SourceID,
					ExternalEventID: meta.ExternalEventID,
				}, nil
			}
			return Result{
				Duplicate:       false,
				Status:          "accepted",
				SourceID:        cached.Context.SourceID,
				ExternalEventID: meta.ExternalEventID,
				RawEventID:      persisted.RawEventID.String(),
			}, nil
		}

		if errors.Is(persistErr, ErrSourceNotFound) || errors.Is(persistErr, ErrSourcePaused) {
			s.cache.Evict(sourceID, cached.Generation)
			return Result{}, persistErr
		}

		if errors.Is(persistErr, ErrStaleSourceRevision) && attempt == 0 {
			if cached, err = s.reloadAndVerify(ctx, cached, headers, rawBody); err != nil {
				return Result{}, err
			}
			fromCache = false
			continue
		}

		return Result{}, persistErr
	}

	return Result{}, ErrStaleSourceRevision
}

// reloadAndVerify checks a webhook again with the source's current settings. Call it only after its signature
// matched, because ForceRefresh has no cooldown.
func (s *Service) reloadAndVerify(ctx context.Context, stale CachedSource, headers http.Header, rawBody []byte) (CachedSource, error) {
	current, err := s.cache.ForceRefresh(ctx, stale.Context.SourceID, stale.Generation)
	if err != nil {
		return CachedSource{}, err
	}
	if current.Context.Status == "paused" {
		return CachedSource{}, ErrSourcePaused
	}
	return current, s.verifyAgainstSource(ctx, current, headers, rawBody, s.now())
}

func (s *Service) verifyAgainstSource(ctx context.Context, cached CachedSource, headers http.Header, rawBody []byte, now time.Time) error {
	a, err := resolveAdapter(s.registry, cached.Context.Provider)
	if err != nil {
		return err
	}
	return verifyWithAdapter(ctx, a, adapter.VerifyInput{
		Headers:         headers,
		RawBody:         rawBody,
		PrimarySecret:   cached.PrimarySecret,
		SecondarySecret: cached.SecondarySecret,
		ReplayWindow:    time.Duration(cached.Context.ReplayWindowSeconds) * time.Second,
		SourceConfig:    cached.Context.Config,
		Now:             now,
	})
}

func (s *Service) extractMetadata(ctx context.Context, cached CachedSource, headers http.Header, rawBody []byte) (EventMetadata, error) {
	a, err := resolveAdapter(s.registry, cached.Context.Provider)
	if err != nil {
		return EventMetadata{}, err
	}
	return extractWithAdapter(ctx, a, headers, rawBody, cached.Context.Config)
}
