package routing

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/netguard"
	"github.com/living-metal/bronze/internal/queue"
)

const (
	// StatusActive routes receive new and resumed deliveries.
	StatusActive = "active"
	// StatusPaused routes hold their unfinished deliveries until reactivated.
	StatusPaused = "paused"
	// StatusDisabled routes hold their unfinished deliveries exactly like paused ones.
	StatusDisabled = "disabled"

	// PayloadModeCanonical delivers the normalized canonical event.
	PayloadModeCanonical = "canonical"
	// PayloadModeRaw delivers the original provider payload.
	PayloadModeRaw = "raw"

	// resumeBatchSize caps how many deliveries one transaction resumes, and so how long it holds the route lock.
	resumeBatchSize = 500

	defaultMaxAttempts             = 10
	defaultTimeoutMS               = 10000
	defaultMaxConcurrency          = 10
	defaultRateLimitPerSec         = 100
	defaultBreakerFailureThreshold = 5
	defaultBreakerCooldownSeconds  = 30
)

var (
	// ErrRouteNotFound indicates the route does not exist within the caller's tenant and environment.
	ErrRouteNotFound = errors.New("route not found")
	// ErrInvalidRoute indicates route input or list parameters that violate route constraints.
	ErrInvalidRoute = errors.New("invalid route")
	// ErrPayloadScopeRequired indicates a change that would send raw payloads somewhere new, made with a key that may not read them.
	ErrPayloadScopeRequired = errors.New(`a raw route needs a key with the "payload" scope`)
	// ErrInvalidCursor indicates a malformed pagination cursor. It is the ledger package's
	// sentinel, so errors from ledger.DecodeCursor match it.
	ErrInvalidCursor = ledger.ErrInvalidCursor
)

// Cursor is a keyset position ordered by (created_at DESC, id DESC). Decode one with ledger.DecodeCursor.
type Cursor = ledger.Cursor

// RouteRecord is a route's current configuration. It never carries signing secret material.
type RouteRecord struct {
	ID                      uuid.UUID       `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the route."`
	TenantID                uuid.UUID       `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment             string          `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	Name                    string          `json:"name" doc:"Human-readable route name."`
	Status                  string          `json:"status" enum:"active,paused,disabled" doc:"Route status. Only active routes send deliveries."`
	DestinationURL          string          `json:"destination_url" doc:"Destination that receives signed deliveries."`
	PayloadMode             string          `json:"payload_mode" enum:"canonical,raw" doc:"Whether deliveries carry the canonical event or the raw provider payload."`
	Filter                  json.RawMessage `json:"filter" doc:"Event filter JSON object. An empty object matches every event."`
	KeyVersion              int32           `json:"key_version" doc:"Encryption key version protecting the primary signing secret."`
	HasSecondarySecret      bool            `json:"has_secondary_secret" doc:"True when the previous signing secret still signs deliveries."`
	SecretRotatedAt         *time.Time      `json:"secret_rotated_at,omitempty" doc:"UTC timestamp of the latest signing secret rotation."`
	MaxAttempts             int32           `json:"max_attempts" doc:"Maximum attempts per delivery."`
	TimeoutMS               int32           `json:"timeout_ms" doc:"HTTP timeout per attempt in milliseconds."`
	MaxConcurrency          int32           `json:"max_concurrency" doc:"Maximum concurrent attempts to this route."`
	RateLimitPerSec         int32           `json:"rate_limit_per_sec" doc:"Maximum attempts started per second."`
	BreakerFailureThreshold int32           `json:"breaker_failure_threshold" doc:"Consecutive failures that open the circuit breaker."`
	BreakerCooldownSeconds  int32           `json:"breaker_cooldown_seconds" doc:"Seconds the circuit breaker stays open before a probe."`
	CurrentRevision         int32           `json:"current_revision" doc:"Revision number new deliveries are planned under."`
	CreatedAt               time.Time       `json:"created_at" doc:"UTC timestamp when the route was created."`
	UpdatedAt               time.Time       `json:"updated_at" doc:"UTC timestamp when the route was last updated."`
}

// RouteRevisionRecord is an immutable snapshot of a route's delivery settings.
type RouteRevisionRecord struct {
	ID                      uuid.UUID       `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the route revision."`
	TenantID                uuid.UUID       `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment             string          `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	RouteID                 uuid.UUID       `json:"route_id" format:"uuid" doc:"Route this revision belongs to."`
	Revision                int32           `json:"revision" doc:"Revision number, starting at 1."`
	DestinationURL          string          `json:"destination_url" doc:"Destination URL in this revision."`
	PayloadMode             string          `json:"payload_mode" enum:"canonical,raw" doc:"Payload mode in this revision."`
	Filter                  json.RawMessage `json:"filter" doc:"Event filter JSON object in this revision."`
	MaxAttempts             int32           `json:"max_attempts" doc:"Maximum attempts per delivery."`
	TimeoutMS               int32           `json:"timeout_ms" doc:"HTTP timeout per attempt in milliseconds."`
	MaxConcurrency          int32           `json:"max_concurrency" doc:"Maximum concurrent attempts to the route."`
	RateLimitPerSec         int32           `json:"rate_limit_per_sec" doc:"Maximum attempts started per second."`
	BreakerFailureThreshold int32           `json:"breaker_failure_threshold" doc:"Consecutive failures that open the circuit breaker."`
	BreakerCooldownSeconds  int32           `json:"breaker_cooldown_seconds" doc:"Seconds the circuit breaker stays open before a probe."`
	CreatedAt               time.Time       `json:"created_at" doc:"UTC timestamp when the revision was created."`
}

// CreateRouteInput describes a new route. Empty PayloadMode and Filter and zero numeric
// settings select the defaults.
type CreateRouteInput struct {
	Name                    string
	DestinationURL          string
	PayloadMode             string
	Filter                  json.RawMessage
	MaxAttempts             int32
	TimeoutMS               int32
	MaxConcurrency          int32
	RateLimitPerSec         int32
	BreakerFailureThreshold int32
	BreakerCooldownSeconds  int32
	AllowRawPayload         bool // true when the caller's key holds the payload scope
}

// UpdateRouteInput carries PATCH semantics: nil fields keep their current value.
type UpdateRouteInput struct {
	Name                    *string
	DestinationURL          *string
	PayloadMode             *string
	Filter                  *json.RawMessage
	MaxAttempts             *int32
	TimeoutMS               *int32
	MaxConcurrency          *int32
	RateLimitPerSec         *int32
	BreakerFailureThreshold *int32
	BreakerCooldownSeconds  *int32
	AllowRawPayload         bool // true when the caller's key holds the payload scope
}

// CreateRouteResult is the only response that ever carries the route's initial signing secret.
type CreateRouteResult struct {
	Route         RouteRecord `json:"route" doc:"Created route."`
	SigningSecret string      `json:"signing_secret" doc:"Signing secret, shown only once."`
}

// String implements fmt.Stringer without exposing the signing secret.
func (r CreateRouteResult) String() string { return redactedSecretResult("CreateRouteResult", r.Route) }

// GoString implements fmt.GoStringer without exposing the signing secret.
func (r CreateRouteResult) GoString() string { return r.String() }

// LogValue implements slog.LogValuer without exposing the signing secret.
func (r CreateRouteResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// RotateSecretResult is the only response that ever carries the rotated signing secret.
type RotateSecretResult struct {
	Route         RouteRecord `json:"route" doc:"Route after rotation."`
	SigningSecret string      `json:"signing_secret" doc:"New signing secret, shown only once."`
}

// String implements fmt.Stringer without exposing the signing secret.
func (r RotateSecretResult) String() string {
	return redactedSecretResult("RotateSecretResult", r.Route)
}

// GoString implements fmt.GoStringer without exposing the signing secret.
func (r RotateSecretResult) GoString() string { return r.String() }

// LogValue implements slog.LogValuer without exposing the signing secret.
func (r RotateSecretResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

func redactedSecretResult(kind string, route RouteRecord) string {
	return fmt.Sprintf("%s{route_id=%s signing_secret=[REDACTED]}", kind, route.ID)
}

// SetStatusResult reports a route after a status change and how many deliveries moved with it.
type SetStatusResult struct {
	Route             RouteRecord `json:"route" doc:"Route after the status change."`
	PausedDeliveries  int         `json:"paused_deliveries" doc:"Deliveries paused by this change."`
	ResumedDeliveries int         `json:"resumed_deliveries" doc:"Deliveries resumed and enqueued by this change."`
}

// RouteFilter specifies the optional status filter and keyset pagination for ListRoutes.
type RouteFilter struct {
	Status *string
	Cursor *Cursor
	Limit  int
}

// RoutePage is a cursor-paginated slice of routes.
type RoutePage struct {
	Data       []RouteRecord `json:"data" doc:"Page of routes ordered by created_at DESC, id DESC."`
	NextCursor string        `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool          `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// Service is the tenant-scoped route management interface used by HTTP API handlers.
type Service interface {
	CreateRoute(ctx context.Context, tenantCtx db.TenantContext, input CreateRouteInput) (CreateRouteResult, error)
	GetRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (RouteRecord, error)
	ListRoutes(ctx context.Context, tenantCtx db.TenantContext, filter RouteFilter) (RoutePage, error)
	UpdateRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID, input UpdateRouteInput) (RouteRecord, error)
	SetRouteStatus(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID, status string) (SetStatusResult, error)
	ListRouteRevisions(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) ([]RouteRevisionRecord, error)
	RotateRouteSecret(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (RotateSecretResult, error)
}

// RiverInserter is the minimal transactional River enqueue interface satisfied by *river.Client[pgx.Tx].
type RiverInserter interface {
	InsertManyTx(ctx context.Context, tx pgx.Tx, params []river.InsertManyParams) ([]*rivertype.JobInsertResult, error)
}

// PostgresService implements Service against PostgreSQL under bronze_app RLS via db.WithTenantTx.
type PostgresService struct {
	pool        *pgxpool.Pool
	riverClient RiverInserter
	keyring     *crypto.Keyring
}

var _ Service = (*PostgresService)(nil)

// NewPostgresService constructs a tenant-scoped route management service.
func NewPostgresService(pool *pgxpool.Pool, riverClient RiverInserter, keyring *crypto.Keyring) (*PostgresService, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if riverClient == nil {
		return nil, errors.New("river client must not be nil")
	}
	if keyring == nil {
		return nil, errors.New("keyring must not be nil")
	}
	return &PostgresService{pool: pool, riverClient: riverClient, keyring: keyring}, nil
}

// CreateRoute persists an active route, its first revision and its breaker state atomically.
// The returned signing secret cannot be retrieved again. A raw route needs AllowRawPayload.
func (s *PostgresService) CreateRoute(ctx context.Context, tenantCtx db.TenantContext, input CreateRouteInput) (CreateRouteResult, error) {
	routeID, err := db.NewID()
	if err != nil {
		return CreateRouteResult{}, err
	}
	route := sqlcgen.Route{
		ID:                      routeID,
		TenantID:                tenantCtx.TenantID,
		Environment:             string(tenantCtx.Environment),
		Name:                    input.Name,
		Status:                  StatusActive,
		DestinationUrl:          input.DestinationURL,
		PayloadMode:             cmp.Or(input.PayloadMode, PayloadModeCanonical),
		Filter:                  input.Filter,
		MaxAttempts:             cmp.Or(input.MaxAttempts, defaultMaxAttempts),
		TimeoutMs:               cmp.Or(input.TimeoutMS, defaultTimeoutMS),
		MaxConcurrency:          cmp.Or(input.MaxConcurrency, defaultMaxConcurrency),
		RateLimitPerSec:         cmp.Or(input.RateLimitPerSec, defaultRateLimitPerSec),
		BreakerFailureThreshold: cmp.Or(input.BreakerFailureThreshold, defaultBreakerFailureThreshold),
		BreakerCooldownSeconds:  cmp.Or(input.BreakerCooldownSeconds, defaultBreakerCooldownSeconds),
		CurrentRevision:         1,
	}
	if vErr := normalizeRoute(&route); vErr != nil {
		return CreateRouteResult{}, vErr
	}
	if route.PayloadMode == PayloadModeRaw && !input.AllowRawPayload {
		return CreateRouteResult{}, ErrPayloadScopeRequired
	}
	secret, ciphertext, keyVersion, err := s.newSigningSecret(tenantCtx, routeID)
	if err != nil {
		return CreateRouteResult{}, err
	}

	var record RouteRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, insErr := q.InsertRoute(txCtx, sqlcgen.InsertRouteParams{
			ID:                      route.ID,
			TenantID:                route.TenantID,
			Environment:             route.Environment,
			Name:                    route.Name,
			Status:                  route.Status,
			DestinationUrl:          route.DestinationUrl,
			PayloadMode:             route.PayloadMode,
			Filter:                  route.Filter,
			SigningSecretCiphertext: ciphertext,
			KeyVersion:              keyVersion,
			MaxAttempts:             route.MaxAttempts,
			TimeoutMs:               route.TimeoutMs,
			MaxConcurrency:          route.MaxConcurrency,
			RateLimitPerSec:         route.RateLimitPerSec,
			BreakerFailureThreshold: route.BreakerFailureThreshold,
			BreakerCooldownSeconds:  route.BreakerCooldownSeconds,
			CurrentRevision:         route.CurrentRevision,
		}); insErr != nil {
			return fmt.Errorf("insert route: %w", insErr)
		}
		if revErr := insertRevision(txCtx, q, &route); revErr != nil {
			return revErr
		}
		var getErr error
		record, getErr = loadRoute(txCtx, q, routeID)
		return getErr
	}); txErr != nil {
		return CreateRouteResult{}, fmt.Errorf("create route: %w", txErr)
	}
	return CreateRouteResult{Route: record, SigningSecret: secret}, nil
}

// GetRoute fetches one route within tenantCtx, returning ErrRouteNotFound when absent.
func (s *PostgresService) GetRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (RouteRecord, error) {
	var record RouteRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var getErr error
		record, getErr = loadRoute(txCtx, sqlcgen.New(tx), id)
		return getErr
	}); txErr != nil {
		return RouteRecord{}, fmt.Errorf("get route %s: %w", id, txErr)
	}
	return record, nil
}

// listRoutesQuery leaves out the secret ciphertext columns, which no list caller needs.
const listRoutesQuery = `SELECT
  id, tenant_id, environment, name, status, destination_url, payload_mode, filter,
  key_version, secondary_key_version, secret_rotated_at,
  max_attempts, timeout_ms, max_concurrency, rate_limit_per_sec,
  breaker_failure_threshold, breaker_cooldown_seconds, current_revision, created_at, updated_at
FROM public.routes
WHERE tenant_id = $1
  AND environment = $2
  AND ($3::text IS NULL OR status = $3)
  AND ($4::timestamptz IS NULL OR (created_at, id) < ($4, $5::uuid))
ORDER BY created_at DESC, id DESC
LIMIT $6`

// ListRoutes returns a cursor-paginated page of routes within tenantCtx, newest first.
func (s *PostgresService) ListRoutes(ctx context.Context, tenantCtx db.TenantContext, filter RouteFilter) (RoutePage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return RoutePage{}, fmt.Errorf("%w: %w", ErrInvalidRoute, err)
	}
	if filter.Status != nil {
		if statusErr := validateStatus(*filter.Status); statusErr != nil {
			return RoutePage{}, statusErr
		}
	}
	var cursorTime *time.Time
	var cursorID *uuid.UUID
	if filter.Cursor != nil {
		if filter.Cursor.Time.IsZero() || filter.Cursor.ID == uuid.Nil {
			return RoutePage{}, ErrInvalidCursor
		}
		cursorTime, cursorID = &filter.Cursor.Time, &filter.Cursor.ID
	}

	items := []RouteRecord{} // an empty page encodes as [], not null
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		rows, qErr := tx.Query(txCtx, listRoutesQuery,
			tenantCtx.TenantID, string(tenantCtx.Environment), filter.Status, cursorTime, cursorID, limit+1)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()

		for rows.Next() {
			var r sqlcgen.Route
			if scanErr := rows.Scan(
				&r.ID,
				&r.TenantID,
				&r.Environment,
				&r.Name,
				&r.Status,
				&r.DestinationUrl,
				&r.PayloadMode,
				&r.Filter,
				&r.KeyVersion,
				&r.SecondaryKeyVersion,
				&r.SecretRotatedAt,
				&r.MaxAttempts,
				&r.TimeoutMs,
				&r.MaxConcurrency,
				&r.RateLimitPerSec,
				&r.BreakerFailureThreshold,
				&r.BreakerCooldownSeconds,
				&r.CurrentRevision,
				&r.CreatedAt,
				&r.UpdatedAt,
			); scanErr != nil {
				return scanErr
			}
			items = append(items, mapRoute(&r))
		}
		return rows.Err()
	}); txErr != nil {
		return RoutePage{}, fmt.Errorf("list routes: %w", txErr)
	}

	if len(items) <= limit {
		return RoutePage{Data: items}, nil
	}
	last := items[limit-1]
	return RoutePage{
		Data:       items[:limit],
		NextCursor: ledger.EncodeCursor(last.CreatedAt, last.ID),
		HasMore:    true,
	}, nil
}

// UpdateRoute applies input to the route and records the result as a new immutable revision.
// Without AllowRawPayload, a raw route keeps its destination and a canonical one cannot become raw.
// Deliveries already planned keep the revision they were planned under.
func (s *PostgresService) UpdateRoute(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID, input UpdateRouteInput) (RouteRecord, error) {
	var record RouteRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		route, lockErr := lockRoute(txCtx, q, id)
		if lockErr != nil {
			return lockErr
		}
		oldMode, oldDestination := route.PayloadMode, route.DestinationUrl // read under the lock, so no concurrent change slips past the check

		patch(&route.Name, input.Name)
		patch(&route.DestinationUrl, input.DestinationURL)
		patch(&route.PayloadMode, input.PayloadMode)
		patch(&route.Filter, input.Filter)
		patch(&route.MaxAttempts, input.MaxAttempts)
		patch(&route.TimeoutMs, input.TimeoutMS)
		patch(&route.MaxConcurrency, input.MaxConcurrency)
		patch(&route.RateLimitPerSec, input.RateLimitPerSec)
		patch(&route.BreakerFailureThreshold, input.BreakerFailureThreshold)
		patch(&route.BreakerCooldownSeconds, input.BreakerCooldownSeconds)
		if vErr := normalizeRoute(&route); vErr != nil {
			return vErr
		}
		if route.PayloadMode == PayloadModeRaw && !input.AllowRawPayload &&
			(oldMode != PayloadModeRaw || oldDestination != route.DestinationUrl) {
			return ErrPayloadScopeRequired
		}
		route.CurrentRevision++

		if _, updErr := q.UpdateRoute(txCtx, sqlcgen.UpdateRouteParams{
			ID:                      route.ID,
			Name:                    route.Name,
			DestinationUrl:          route.DestinationUrl,
			PayloadMode:             route.PayloadMode,
			Filter:                  route.Filter,
			MaxAttempts:             route.MaxAttempts,
			TimeoutMs:               route.TimeoutMs,
			MaxConcurrency:          route.MaxConcurrency,
			RateLimitPerSec:         route.RateLimitPerSec,
			BreakerFailureThreshold: route.BreakerFailureThreshold,
			BreakerCooldownSeconds:  route.BreakerCooldownSeconds,
			CurrentRevision:         route.CurrentRevision,
		}); updErr != nil {
			return fmt.Errorf("persist route: %w", updErr)
		}
		if revErr := insertRevision(txCtx, q, &route); revErr != nil {
			return revErr
		}
		var getErr error
		record, getErr = loadRoute(txCtx, q, id)
		return getErr
	}); txErr != nil {
		return RouteRecord{}, fmt.Errorf("update route %s: %w", id, txErr)
	}
	return record, nil
}

// SetRouteStatus changes a route's status and moves its unfinished deliveries: paused and disabled
// hold them all in the same transaction, active resumes and enqueues them in batches.
// The first batch commits with the status. If a later batch fails, the route stays active and the
// rest stay paused, so setting active again resumes them. If the route stops being active between
// batches, resuming ends and the result carries the route's newer status.
func (s *PostgresService) SetRouteStatus(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID, status string) (SetStatusResult, error) {
	if err := validateStatus(status); err != nil {
		return SetStatusResult{}, err
	}

	var result SetStatusResult
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, lockErr := lockRoute(txCtx, q, id); lockErr != nil {
			return lockErr
		}
		if _, updErr := q.UpdateRouteStatus(txCtx, sqlcgen.UpdateRouteStatusParams{ID: id, Status: status}); updErr != nil {
			return fmt.Errorf("persist route status: %w", updErr)
		}

		if status == StatusActive {
			var resErr error
			if result.ResumedDeliveries, resErr = s.resumeBatch(txCtx, tx, tenantCtx, id); resErr != nil {
				return resErr
			}
		} else {
			paused, pauseErr := q.PauseRoutePendingDeliveries(txCtx, sqlcgen.PauseRoutePendingDeliveriesParams{
				TenantID:    tenantCtx.TenantID,
				Environment: string(tenantCtx.Environment),
				RouteID:     id,
			})
			if pauseErr != nil {
				return fmt.Errorf("pause pending deliveries: %w", pauseErr)
			}
			result.PausedDeliveries = len(paused)
		}

		var getErr error
		result.Route, getErr = loadRoute(txCtx, q, id)
		return getErr
	}); txErr != nil {
		return SetStatusResult{}, fmt.Errorf("set route %s status: %w", id, txErr)
	}

	for resumed := result.ResumedDeliveries; resumed == resumeBatchSize; result.ResumedDeliveries += resumed {
		if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
			route, err := lockRoute(txCtx, sqlcgen.New(tx), id)
			if err != nil {
				return err
			}
			result.Route = mapRoute(&route)
			if route.Status != StatusActive {
				resumed = 0
				return nil
			}
			resumed, err = s.resumeBatch(txCtx, tx, tenantCtx, id)
			return err
		}); txErr != nil {
			return SetStatusResult{}, fmt.Errorf("resume route %s after %d deliveries: %w", id, result.ResumedDeliveries, txErr)
		}
	}
	return result, nil
}

// resumeBatch resumes and enqueues up to resumeBatchSize paused deliveries. The caller must hold the route lock.
func (s *PostgresService) resumeBatch(ctx context.Context, tx pgx.Tx, tenantCtx db.TenantContext, routeID uuid.UUID) (int, error) {
	resumed, err := sqlcgen.New(tx).ResumeRoutePausedDeliveries(ctx, sqlcgen.ResumeRoutePausedDeliveriesParams{
		TenantID:    tenantCtx.TenantID,
		Environment: string(tenantCtx.Environment),
		RouteID:     routeID,
		BatchLimit:  resumeBatchSize,
	})
	if err != nil {
		return 0, fmt.Errorf("resume paused deliveries: %w", err)
	}
	if len(resumed) == 0 {
		return 0, nil // River rejects an empty batch
	}

	jobs := make([]river.InsertManyParams, len(resumed))
	for i, delivery := range resumed {
		jobs[i].Args = queue.ExecuteDeliveryArgs{
			TenantID:    tenantCtx.TenantID,
			Environment: string(tenantCtx.Environment),
			RouteID:     delivery.RouteID,
			DeliveryID:  delivery.ID,
			RequestID:   logging.RequestIDFromContext(ctx),
		}
	}
	if _, err := s.riverClient.InsertManyTx(ctx, tx, jobs); err != nil {
		return 0, fmt.Errorf("enqueue %d resumed deliveries: %w", len(jobs), err)
	}
	return len(resumed), nil
}

// ListRouteRevisions returns every revision of a route, newest first.
func (s *PostgresService) ListRouteRevisions(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) ([]RouteRevisionRecord, error) {
	var rows []sqlcgen.RouteRevision
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		rows, qErr = sqlcgen.New(tx).ListRouteRevisions(txCtx, sqlcgen.ListRouteRevisionsParams{
			TenantID:    tenantCtx.TenantID,
			Environment: string(tenantCtx.Environment),
			RouteID:     id,
		})
		return qErr
	}); txErr != nil {
		return nil, fmt.Errorf("list route %s revisions: %w", id, txErr)
	}
	// Every route is created together with revision 1.
	if len(rows) == 0 {
		return nil, fmt.Errorf("list route %s revisions: %w", id, ErrRouteNotFound)
	}

	records := make([]RouteRevisionRecord, len(rows))
	for i := range rows {
		records[i] = mapRouteRevision(&rows[i])
	}
	return records, nil
}

// RotateRouteSecret replaces the signing secret and keeps the previous one as secondary, so
// receivers can verify either signature. A second rotation drops the older secret.
func (s *PostgresService) RotateRouteSecret(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (RotateSecretResult, error) {
	var result RotateSecretResult
	if txErr := db.WithTenantTx(ctx, s.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if _, lockErr := lockRoute(txCtx, q, id); lockErr != nil {
			return lockErr
		}
		secret, ciphertext, keyVersion, secErr := s.newSigningSecret(tenantCtx, id)
		if secErr != nil {
			return secErr
		}
		if _, rotErr := q.RotateRouteSigningSecret(txCtx, sqlcgen.RotateRouteSigningSecretParams{
			ID:                      id,
			SigningSecretCiphertext: ciphertext,
			KeyVersion:              keyVersion,
		}); rotErr != nil {
			return fmt.Errorf("persist signing secret: %w", rotErr)
		}
		record, getErr := loadRoute(txCtx, q, id)
		if getErr != nil {
			return getErr
		}
		result = RotateSecretResult{Route: record, SigningSecret: secret}
		return nil
	}); txErr != nil {
		return RotateSecretResult{}, fmt.Errorf("rotate route %s secret: %w", id, txErr)
	}
	return result, nil
}

func (s *PostgresService) newSigningSecret(tenantCtx db.TenantContext, routeID uuid.UUID) (secret string, ciphertext []byte, keyVersion int32, err error) {
	secret, err = crypto.GenerateSigningSecret()
	if err != nil {
		return "", nil, 0, err
	}
	plaintext := []byte(secret)
	defer clear(plaintext)

	aad := crypto.RouteSecretAAD(tenantCtx.TenantID, string(tenantCtx.Environment), routeID, s.keyring.ActiveVersion())
	ciphertext, keyVersion, err = s.keyring.Encrypt(plaintext, aad)
	if err != nil {
		return "", nil, 0, fmt.Errorf("encrypt route signing secret: %w", err)
	}
	return secret, ciphertext, keyVersion, nil
}

// normalizeRoute validates r's configurable fields and rewrites name and filter to their stored form.
func normalizeRoute(r *sqlcgen.Route) error {
	var err error
	if r.Name, err = domain.NormalizeName(r.Name); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRoute, err)
	}
	if _, err = netguard.ValidateDestinationURL(r.DestinationUrl); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRoute, err)
	}
	if r.PayloadMode != PayloadModeCanonical && r.PayloadMode != PayloadModeRaw {
		return fmt.Errorf("%w: payload_mode must be %s or %s", ErrInvalidRoute, PayloadModeCanonical, PayloadModeRaw)
	}

	filter, err := ParseAndValidateFilter(r.Filter)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRoute, err)
	}
	if r.Filter, err = filter.CanonicalJSON(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRoute, err)
	}

	// Bounds mirror the CHECK constraints on public.routes.
	for _, field := range []struct {
		name            string
		value, min, max int32
	}{
		{"max_attempts", r.MaxAttempts, 1, 50},
		{"timeout_ms", r.TimeoutMs, 500, 60000},
		{"max_concurrency", r.MaxConcurrency, 1, 256},
		{"rate_limit_per_sec", r.RateLimitPerSec, 1, 10000},
		{"breaker_failure_threshold", r.BreakerFailureThreshold, 1, 100},
		{"breaker_cooldown_seconds", r.BreakerCooldownSeconds, 1, 3600},
	} {
		if field.value < field.min || field.value > field.max {
			return fmt.Errorf("%w: %s must be between %d and %d", ErrInvalidRoute, field.name, field.min, field.max)
		}
	}
	return nil
}

func validateStatus(status string) error {
	switch status {
	case StatusActive, StatusPaused, StatusDisabled:
		return nil
	default:
		return fmt.Errorf("%w: status must be %s, %s or %s", ErrInvalidRoute, StatusActive, StatusPaused, StatusDisabled)
	}
}

func patch[T any](dst, value *T) {
	if value != nil {
		*dst = *value
	}
}

func lockRoute(ctx context.Context, q *sqlcgen.Queries, id uuid.UUID) (sqlcgen.Route, error) {
	route, err := q.GetRouteByIDForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return sqlcgen.Route{}, ErrRouteNotFound
	}
	if err != nil {
		return sqlcgen.Route{}, fmt.Errorf("lock route: %w", err)
	}
	return route, nil
}

func loadRoute(ctx context.Context, q *sqlcgen.Queries, id uuid.UUID) (RouteRecord, error) {
	route, err := q.GetRouteByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return RouteRecord{}, ErrRouteNotFound
	}
	if err != nil {
		return RouteRecord{}, fmt.Errorf("load route: %w", err)
	}
	return mapRoute(&route), nil
}

func insertRevision(ctx context.Context, q *sqlcgen.Queries, r *sqlcgen.Route) error {
	id, err := db.NewID()
	if err != nil {
		return err
	}
	if _, err := q.InsertRouteRevision(ctx, sqlcgen.InsertRouteRevisionParams{
		ID:                      id,
		TenantID:                r.TenantID,
		Environment:             r.Environment,
		RouteID:                 r.ID,
		Revision:                r.CurrentRevision,
		DestinationUrl:          r.DestinationUrl,
		PayloadMode:             r.PayloadMode,
		Filter:                  r.Filter,
		MaxAttempts:             r.MaxAttempts,
		TimeoutMs:               r.TimeoutMs,
		MaxConcurrency:          r.MaxConcurrency,
		RateLimitPerSec:         r.RateLimitPerSec,
		BreakerFailureThreshold: r.BreakerFailureThreshold,
		BreakerCooldownSeconds:  r.BreakerCooldownSeconds,
	}); err != nil {
		return fmt.Errorf("insert route revision %d: %w", r.CurrentRevision, err)
	}
	return nil
}

func mapRoute(r *sqlcgen.Route) RouteRecord {
	record := RouteRecord{
		ID:                      r.ID,
		TenantID:                r.TenantID,
		Environment:             r.Environment,
		Name:                    r.Name,
		Status:                  r.Status,
		DestinationURL:          r.DestinationUrl,
		PayloadMode:             r.PayloadMode,
		Filter:                  r.Filter,
		KeyVersion:              r.KeyVersion,
		HasSecondarySecret:      r.SecondaryKeyVersion != nil,
		MaxAttempts:             r.MaxAttempts,
		TimeoutMS:               r.TimeoutMs,
		MaxConcurrency:          r.MaxConcurrency,
		RateLimitPerSec:         r.RateLimitPerSec,
		BreakerFailureThreshold: r.BreakerFailureThreshold,
		BreakerCooldownSeconds:  r.BreakerCooldownSeconds,
		CurrentRevision:         r.CurrentRevision,
		CreatedAt:               r.CreatedAt.UTC(),
		UpdatedAt:               r.UpdatedAt.UTC(),
	}
	if r.SecretRotatedAt != nil {
		rotatedAt := r.SecretRotatedAt.UTC()
		record.SecretRotatedAt = &rotatedAt
	}
	return record
}

func mapRouteRevision(r *sqlcgen.RouteRevision) RouteRevisionRecord {
	return RouteRevisionRecord{
		ID:                      r.ID,
		TenantID:                r.TenantID,
		Environment:             r.Environment,
		RouteID:                 r.RouteID,
		Revision:                r.Revision,
		DestinationURL:          r.DestinationUrl,
		PayloadMode:             r.PayloadMode,
		Filter:                  r.Filter,
		MaxAttempts:             r.MaxAttempts,
		TimeoutMS:               r.TimeoutMs,
		MaxConcurrency:          r.MaxConcurrency,
		RateLimitPerSec:         r.RateLimitPerSec,
		BreakerFailureThreshold: r.BreakerFailureThreshold,
		BreakerCooldownSeconds:  r.BreakerCooldownSeconds,
		CreatedAt:               r.CreatedAt.UTC(),
	}
}
