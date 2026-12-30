package delivery

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/routing"
)

// Persisted deliveries.status and routes.status values used by the planner, worker and replay service.
const (
	statusPending   = "pending"
	statusInFlight  = "in_flight"
	statusSnoozed   = "snoozed"
	statusPaused    = "paused"
	statusDelivered = "delivered"
	statusDLQ       = "dlq"

	routeActive = "active"
	routePaused = "paused"
)

// Planner records one logical delivery per matching route and enqueues its job unless the route is paused.
type Planner struct {
	river *river.Client[pgx.Tx]
}

// NewPlanner constructs a Planner. An insert-only River client is enough.
func NewPlanner(riverClient *river.Client[pgx.Tx]) (*Planner, error) {
	if riverClient == nil {
		return nil, errors.New("river client must not be nil")
	}
	return &Planner{river: riverClient}, nil
}

// PlanDeliveries plans event for every active or paused route whose filter matches, inside the
// caller's tenant transaction. A paused route's delivery waits for the resume that enqueues it. It does no network I/O, and replanning the same event adds nothing.
func (p *Planner) PlanDeliveries(ctx context.Context, tx pgx.Tx, tenantCtx db.TenantContext,
	event domain.CanonicalEvent, entries []domain.LedgerEntry,
) error {
	q := sqlcgen.New(tx)
	routes, err := q.ListPlannableRoutes(ctx, sqlcgen.ListPlannableRoutesParams{
		TenantID:    tenantCtx.TenantID,
		Environment: string(tenantCtx.Environment),
	})
	if err != nil {
		return fmt.Errorf("list plannable routes: %w", err)
	}

	attrs := eventAttributes(event, entries)
	for i := range routes {
		route := &routes[i]
		// Skipping an unreadable filter would silently lose a delivery, so fail and let the job retry.
		filter, err := routing.ParseAndValidateFilter(route.Filter)
		if err != nil {
			return fmt.Errorf("route %s: %w", route.ID, err)
		}
		if !filter.Matches(attrs) {
			continue
		}
		status := statusPending
		if route.Status == routePaused {
			// Hold off a resume until this commits, or it could miss the new row and leave it paused with no job.
			current, err := q.GetRouteByIDForShare(ctx, route.ID)
			if err != nil {
				return fmt.Errorf("lock paused route %s: %w", route.ID, err)
			}
			switch current.Status {
			case routeActive: // resumed since it was listed
			case routePaused:
				status = statusPaused
			default:
				continue
			}
		}
		if _, err := insertDelivery(ctx, tx, p.river, sqlcgen.InsertDeliveryIfNotExistsParams{
			TenantID:          tenantCtx.TenantID,
			Environment:       string(tenantCtx.Environment),
			RouteID:           route.ID,
			RouteRevision:     route.CurrentRevision,
			CanonicalEventID:  event.ID,
			RawEventID:        event.RawEventID,
			RawEventCreatedAt: event.RawEventCreatedAt.UTC(),
			Status:            status,
			MaxAttempts:       route.MaxAttempts,
		}); err != nil && !errors.Is(err, pgx.ErrNoRows) { // no row: this event is already planned for the route
			return fmt.Errorf("plan delivery to route %s: %w", route.ID, err)
		}
	}
	return nil
}

// insertDelivery assigns the delivery its ID and idempotency key, then writes it and its job in tx.
// A paused delivery gets no job, because resuming its route enqueues one.
// It returns pgx.ErrNoRows, enqueuing nothing, when an equivalent delivery already exists.
func insertDelivery(ctx context.Context, tx pgx.Tx, client *river.Client[pgx.Tx], d sqlcgen.InsertDeliveryIfNotExistsParams) (uuid.UUID, error) {
	id, err := db.NewID()
	if err != nil {
		return uuid.Nil, err
	}
	d.ID, d.IdempotencyKey = id, "del_"+id.String()
	if _, err := sqlcgen.New(tx).InsertDeliveryIfNotExists(ctx, d); err != nil {
		return uuid.Nil, fmt.Errorf("insert delivery: %w", err)
	}
	if d.Status == statusPaused {
		return id, nil
	}
	if _, err := client.InsertTx(ctx, tx, queue.ExecuteDeliveryArgs{
		TenantID:    d.TenantID,
		Environment: d.Environment,
		RouteID:     d.RouteID,
		DeliveryID:  id,
		RequestID:   logging.RequestIDFromContext(ctx),
	}, nil); err != nil {
		return uuid.Nil, fmt.Errorf("enqueue delivery %s: %w", id, err)
	}
	return id, nil
}

func eventAttributes(event domain.CanonicalEvent, entries []domain.LedgerEntry) routing.EventAttributes {
	attrs := routing.EventAttributes{
		Provider:         event.Provider,
		EventType:        string(event.EventType),
		ExternalObjectID: event.ExternalObjectID,
		Entries:          make([]routing.EntryAmount, 0, len(entries)),
	}
	for i := range entries {
		e := &entries[i]
		attrs.Entries = append(attrs.Entries, routing.EntryAmount{
			Currency:    string(e.Currency),
			Direction:   string(e.Direction),
			Status:      string(e.Status),
			AmountMinor: e.AmountMinor,
		})
	}
	return attrs
}
