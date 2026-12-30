package delivery

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ledger"
)

var (
	// ErrDeliveryNotFound indicates no such delivery in the caller's tenant and environment.
	ErrDeliveryNotFound = errors.New("delivery not found")
	// ErrDLQEntryNotFound indicates no such DLQ entry in the caller's tenant and environment.
	ErrDLQEntryNotFound = errors.New("dlq entry not found")
)

// Cursor is a (created_at, id) keyset position. Encode and decode it with package ledger, so
// every Bronze list endpoint shares one cursor format.
type Cursor = ledger.Cursor

// DeliveryRecord is one logical delivery. Its fields mirror sqlcgen.Delivery.
type DeliveryRecord struct { //nolint:revive // Named to stand beside its DLQ counterpart in the API schema.
	ID                   uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the logical delivery, sent as X-Bronze-Delivery-Id."`
	TenantID             uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment          string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	RouteID              uuid.UUID  `json:"route_id" format:"uuid" doc:"Destination route UUID."`
	RouteRevision        int32      `json:"route_revision" doc:"Route revision this delivery was planned under."`
	CanonicalEventID     uuid.UUID  `json:"canonical_event_id" format:"uuid" doc:"Canonical event being delivered."`
	RawEventID           uuid.UUID  `json:"raw_event_id" format:"uuid" doc:"Originating raw webhook receipt."`
	RawEventCreatedAt    time.Time  `json:"raw_event_created_at" doc:"Timestamp partition key of the originating receipt."`
	IdempotencyKey       string     `json:"idempotency_key" doc:"Key sent unchanged on every attempt as X-Bronze-Idempotency-Key."`
	Status               string     `json:"status" enum:"pending,in_flight,snoozed,paused,delivered,dlq" doc:"Delivery lifecycle status. delivered means the receiver acknowledged it, not that it booked anything."`
	AttemptCount         int32      `json:"attempt_count" doc:"Attempts claimed so far."`
	MaxAttempts          int32      `json:"max_attempts" doc:"Attempt budget before the delivery is dead-lettered."`
	CircuitDeferralCount int32      `json:"circuit_deferral_count" doc:"Times an open circuit breaker postponed the delivery. A deferral uses no attempt."`
	HasUncertainAttempt  bool       `json:"has_uncertain_attempt" doc:"True when a worker stopped before recording a response, so the receiver may have processed an attempt."`
	NextAttemptAt        *time.Time `json:"next_attempt_at,omitempty" doc:"Earliest UTC time of the next attempt."`
	LastAttemptAt        *time.Time `json:"last_attempt_at,omitempty" doc:"UTC start time of the latest attempt."`
	DeliveredAt          *time.Time `json:"delivered_at,omitempty" doc:"UTC time the receiver acknowledged the delivery."`
	LastStatusCode       *int32     `json:"last_status_code,omitempty" doc:"HTTP status of the latest recorded response."`
	LastError            string     `json:"last_error,omitempty" doc:"Latest failure or deferral reason."`
	ParentDeliveryID     *uuid.UUID `json:"parent_delivery_id,omitempty" format:"uuid" doc:"Delivery this one replays."`
	ReplayBatchID        *uuid.UUID `json:"replay_batch_id,omitempty" format:"uuid" doc:"Replay request that created this delivery."`
	ReplayActor          string     `json:"replay_actor,omitempty" doc:"Who requested the replay."`
	ReplayReason         string     `json:"replay_reason,omitempty" doc:"Why the replay was requested."`
	CreatedAt            time.Time  `json:"created_at" doc:"UTC time the delivery was planned."`
	UpdatedAt            time.Time  `json:"updated_at" doc:"UTC time of the latest change."`
}

// DeliveryAttemptRecord is one immutable attempt. Its fields mirror sqlcgen.DeliveryAttempt.
type DeliveryAttemptRecord struct { //nolint:revive // Named to stand beside its DLQ counterpart in the API schema.
	ID              uuid.UUID `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the attempt."`
	TenantID        uuid.UUID `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment     string    `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	DeliveryID      uuid.UUID `json:"delivery_id" format:"uuid" doc:"Logical delivery this attempt belongs to."`
	RouteID         uuid.UUID `json:"route_id" format:"uuid" doc:"Destination route UUID."`
	RouteRevision   int32     `json:"route_revision" doc:"Route revision used for the attempt."`
	AttemptNumber   int32     `json:"attempt_number" doc:"1-based attempt number within the delivery."`
	Outcome         string    `json:"outcome" enum:"delivered,failed,timeout,ssrf_blocked,uncertain" doc:"Observed outcome. uncertain means no response was recorded."`
	HttpStatus      *int32    `json:"http_status,omitempty" doc:"HTTP response status, when one arrived."`
	ResponseSnippet string    `json:"response_snippet,omitempty" doc:"First bytes of the response body, at most 4096."`
	ErrorMessage    string    `json:"error_message,omitempty" doc:"Failure detail."`
	DurationMs      int32     `json:"duration_ms" doc:"Attempt duration in milliseconds; 0 when uncertain."`
	StartedAt       time.Time `json:"started_at" doc:"UTC time the attempt was claimed."`
	CompletedAt     time.Time `json:"completed_at" doc:"UTC time the response arrived, or the uncertain attempt was found."`
	CreatedAt       time.Time `json:"created_at" doc:"UTC time the attempt was recorded."`
}

// DLQRecord is one dead-lettered delivery. Its fields mirror sqlcgen.DlqEntry.
type DLQRecord struct {
	ID               uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the DLQ entry."`
	TenantID         uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment      string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	DeliveryID       uuid.UUID  `json:"delivery_id" format:"uuid" doc:"Delivery that exhausted its attempts."`
	RouteID          uuid.UUID  `json:"route_id" format:"uuid" doc:"Destination route UUID."`
	CanonicalEventID uuid.UUID  `json:"canonical_event_id" format:"uuid" doc:"Canonical event that was not delivered."`
	Status           string     `json:"status" enum:"open,replayed" doc:"Operator handling status. replayed does not mean the replay succeeded."`
	FailureReason    string     `json:"failure_reason" doc:"Why the delivery was dead-lettered."`
	LastHttpStatus   *int32     `json:"last_http_status,omitempty" doc:"HTTP status of the final attempt, when one arrived."`
	AttemptCount     int32      `json:"attempt_count" doc:"Attempts made before dead-lettering."`
	ReplayedCount    int32      `json:"replayed_count" doc:"Times this entry was replayed."`
	LastReplayedAt   *time.Time `json:"last_replayed_at,omitempty" doc:"UTC time of the latest replay."`
	LastReplayedBy   string     `json:"last_replayed_by,omitempty" doc:"Who requested the latest replay."`
	LastReplayReason string     `json:"last_replay_reason,omitempty" doc:"Why the latest replay was requested."`
	CreatedAt        time.Time  `json:"created_at" doc:"UTC time the delivery was dead-lettered."`
	UpdatedAt        time.Time  `json:"updated_at" doc:"UTC time of the latest change."`
}

// DeliveryFilter narrows ListDeliveries. From and To are inclusive bounds on created_at.
type DeliveryFilter struct { //nolint:revive // Named to stand beside its DLQ counterpart in the API schema.
	RouteID          *uuid.UUID
	CanonicalEventID *uuid.UUID
	Status           *string
	From             *time.Time
	To               *time.Time
	Cursor           *Cursor
	Limit            int // 1..ledger.MaxPageLimit; 0 selects ledger.DefaultPageLimit
}

// DLQFilter narrows ListDLQEntries. From and To are inclusive bounds on created_at.
type DLQFilter struct {
	RouteID *uuid.UUID
	Status  *string
	From    *time.Time
	To      *time.Time
	Cursor  *Cursor
	Limit   int // 1..ledger.MaxPageLimit; 0 selects ledger.DefaultPageLimit
}

// DeliveryPage is a cursor-paginated slice of deliveries.
type DeliveryPage struct { //nolint:revive // Named to stand beside its DLQ counterpart in the API schema.
	Data       []DeliveryRecord `json:"data" doc:"Page of deliveries ordered by created_at DESC, id DESC."`
	NextCursor string           `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool             `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// DLQPage is a cursor-paginated slice of DLQ entries.
type DLQPage struct {
	Data       []DLQRecord `json:"data" doc:"Page of DLQ entries ordered by created_at DESC, id DESC."`
	NextCursor string      `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool        `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// QueryStore is the tenant-scoped read-only delivery history used by HTTP API handlers.
type QueryStore interface {
	ListDeliveries(ctx context.Context, tenantCtx db.TenantContext, filter DeliveryFilter) (DeliveryPage, error)
	GetDelivery(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DeliveryRecord, error)
	ListDeliveryAttempts(ctx context.Context, tenantCtx db.TenantContext, deliveryID uuid.UUID) ([]DeliveryAttemptRecord, error)
	ListDLQEntries(ctx context.Context, tenantCtx db.TenantContext, filter DLQFilter) (DLQPage, error)
	GetDLQEntry(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DLQRecord, error)
}

// PostgresQueryStore implements QueryStore under bronze_app RLS via db.WithTenantTx.
type PostgresQueryStore struct {
	pool *pgxpool.Pool
}

var _ QueryStore = (*PostgresQueryStore)(nil)

// NewPostgresQueryStore constructs a PostgresQueryStore.
func NewPostgresQueryStore(pool *pgxpool.Pool) (*PostgresQueryStore, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	return &PostgresQueryStore{pool: pool}, nil
}

// ListDeliveries returns one page of deliveries, newest first.
func (s *PostgresQueryStore) ListDeliveries(ctx context.Context, tenantCtx db.TenantContext, filter DeliveryFilter) (DeliveryPage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return DeliveryPage{}, err
	}
	q := newListQuery(tenantCtx, `SELECT
  t.id, t.tenant_id, t.environment, t.route_id, t.route_revision, t.canonical_event_id, t.raw_event_id,
  t.raw_event_created_at, t.idempotency_key, t.status, t.attempt_count, t.max_attempts,
  t.circuit_deferral_count, t.has_uncertain_attempt,
  t.next_attempt_at, t.last_attempt_at, t.delivered_at, t.last_status_code, t.last_error, t.parent_delivery_id,
  t.replay_batch_id, t.replay_actor, t.replay_reason, t.created_at, t.updated_at
FROM public.deliveries t`)
	if filter.RouteID != nil {
		q.add(" AND t.route_id = ?", *filter.RouteID)
	}
	if filter.CanonicalEventID != nil {
		q.add(" AND t.canonical_event_id = ?", *filter.CanonicalEventID)
	}
	if filter.Status != nil {
		q.add(" AND t.status = ?", *filter.Status)
	}
	q.addWindow(filter.From, filter.To, filter.Cursor, limit)

	var rows []sqlcgen.Delivery
	if err = db.WithTenantTx(ctx, s.pool, tenantCtx, func(ctx context.Context, tx pgx.Tx) (err error) {
		rows, err = collectList[sqlcgen.Delivery](ctx, tx, q)
		return err
	}); err != nil {
		return DeliveryPage{}, fmt.Errorf("list deliveries: %w", err)
	}

	rows, next := trimPage(rows, limit, func(r *sqlcgen.Delivery) Cursor { return Cursor{Time: r.CreatedAt, ID: r.ID} })
	page := DeliveryPage{Data: make([]DeliveryRecord, len(rows)), NextCursor: next, HasMore: next != ""}
	for i := range rows {
		page.Data[i] = DeliveryRecord(rows[i])
	}
	return page, nil
}

// GetDelivery returns one delivery, or ErrDeliveryNotFound.
func (s *PostgresQueryStore) GetDelivery(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DeliveryRecord, error) {
	var row sqlcgen.Delivery
	err := db.WithTenantTx(ctx, s.pool, tenantCtx, func(ctx context.Context, tx pgx.Tx) (err error) {
		row, err = sqlcgen.New(tx).GetDeliveryByID(ctx, id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DeliveryRecord{}, ErrDeliveryNotFound
	}
	if err != nil {
		return DeliveryRecord{}, fmt.Errorf("get delivery %s: %w", id, err)
	}
	return DeliveryRecord(row), nil
}

// ListDeliveryAttempts returns every attempt of a delivery in order, or ErrDeliveryNotFound. The
// route's attempt budget (at most 50) bounds the result.
func (s *PostgresQueryStore) ListDeliveryAttempts(ctx context.Context, tenantCtx db.TenantContext, deliveryID uuid.UUID) ([]DeliveryAttemptRecord, error) {
	var rows []sqlcgen.DeliveryAttempt
	err := db.WithTenantTx(ctx, s.pool, tenantCtx, func(ctx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		_, err := q.GetDeliveryByID(ctx, deliveryID)
		if err != nil {
			return err
		}
		rows, err = q.ListDeliveryAttempts(ctx, sqlcgen.ListDeliveryAttemptsParams{
			TenantID: tenantCtx.TenantID, Environment: string(tenantCtx.Environment), DeliveryID: deliveryID,
		})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrDeliveryNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("list attempts of delivery %s: %w", deliveryID, err)
	}
	attempts := make([]DeliveryAttemptRecord, len(rows))
	for i := range rows {
		attempts[i] = DeliveryAttemptRecord(rows[i])
	}
	return attempts, nil
}

// ListDLQEntries returns one page of DLQ entries, newest first.
func (s *PostgresQueryStore) ListDLQEntries(ctx context.Context, tenantCtx db.TenantContext, filter DLQFilter) (DLQPage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return DLQPage{}, err
	}
	q := newListQuery(tenantCtx, `SELECT
  t.id, t.tenant_id, t.environment, t.delivery_id, t.route_id, t.canonical_event_id, t.status, t.failure_reason,
  t.last_http_status, t.attempt_count, t.replayed_count, t.last_replayed_at, t.last_replayed_by,
  t.last_replay_reason, t.created_at, t.updated_at
FROM public.dlq_entries t`)
	if filter.RouteID != nil {
		q.add(" AND t.route_id = ?", *filter.RouteID)
	}
	if filter.Status != nil {
		q.add(" AND t.status = ?", *filter.Status)
	}
	q.addWindow(filter.From, filter.To, filter.Cursor, limit)

	var rows []sqlcgen.DlqEntry
	if err = db.WithTenantTx(ctx, s.pool, tenantCtx, func(ctx context.Context, tx pgx.Tx) (err error) {
		rows, err = collectList[sqlcgen.DlqEntry](ctx, tx, q)
		return err
	}); err != nil {
		return DLQPage{}, fmt.Errorf("list dlq entries: %w", err)
	}

	rows, next := trimPage(rows, limit, func(r *sqlcgen.DlqEntry) Cursor { return Cursor{Time: r.CreatedAt, ID: r.ID} })
	page := DLQPage{Data: make([]DLQRecord, len(rows)), NextCursor: next, HasMore: next != ""}
	for i := range rows {
		page.Data[i] = DLQRecord(rows[i])
	}
	return page, nil
}

// GetDLQEntry returns one DLQ entry, or ErrDLQEntryNotFound.
func (s *PostgresQueryStore) GetDLQEntry(ctx context.Context, tenantCtx db.TenantContext, id uuid.UUID) (DLQRecord, error) {
	var row sqlcgen.DlqEntry
	err := db.WithTenantTx(ctx, s.pool, tenantCtx, func(ctx context.Context, tx pgx.Tx) (err error) {
		row, err = sqlcgen.New(tx).GetDLQEntryByID(ctx, id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DLQRecord{}, ErrDLQEntryNotFound
	}
	if err != nil {
		return DLQRecord{}, fmt.Errorf("get dlq entry %s: %w", id, err)
	}
	return DLQRecord(row), nil
}

// listQuery builds a tenant-scoped, newest-first keyset query over a table aliased t.
type listQuery struct {
	sql  strings.Builder
	args []any
}

func newListQuery(tenantCtx db.TenantContext, selectFrom string) *listQuery {
	q := &listQuery{}
	q.add(selectFrom+"\nWHERE t.tenant_id = ? AND t.environment = ?", tenantCtx.TenantID, string(tenantCtx.Environment))
	return q
}

// add appends constant SQL, numbering one placeholder per "?".
func (q *listQuery) add(clause string, args ...any) {
	for _, arg := range args {
		q.args = append(q.args, arg)
		clause = strings.Replace(clause, "?", "$"+strconv.Itoa(len(q.args)), 1)
	}
	q.sql.WriteString(clause)
}

// addWindow appends the time bounds, cursor, order and a limit one past the page size.
func (q *listQuery) addWindow(from, to *time.Time, cursor *Cursor, limit int) {
	if from != nil {
		q.add(" AND t.created_at >= ?", from.UTC())
	}
	if to != nil {
		q.add(" AND t.created_at <= ?", to.UTC())
	}
	if cursor != nil {
		q.add(" AND (t.created_at, t.id) < (?::timestamptz, ?::uuid)", cursor.Time.UTC(), cursor.ID)
	}
	q.add(" ORDER BY t.created_at DESC, t.id DESC LIMIT ?", limit+1)
}

func collectList[T any](ctx context.Context, tx pgx.Tx, q *listQuery) ([]T, error) {
	rows, err := tx.Query(ctx, q.sql.String(), q.args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[T])
}

// trimPage drops the look-ahead row and returns the next page's cursor, or "" on the last page.
func trimPage[T any](rows []T, limit int, position func(*T) Cursor) (page []T, nextCursor string) {
	if len(rows) <= limit {
		return rows, ""
	}
	last := position(&rows[limit-1])
	return rows[:limit], ledger.EncodeCursor(last.Time, last.ID)
}
