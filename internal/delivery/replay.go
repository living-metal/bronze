package delivery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ledger"
)

const (
	// MaxReplayReasonLength bounds ReplayInput.Reason in characters.
	MaxReplayReasonLength = 512
	// MaxReplayDLQIDs bounds ReplayInput.DLQIDs.
	MaxReplayDLQIDs = 100
)

// Reasons reported in ReplayPreviewItem.SkipReason.
const (
	SkipRouteNotActive       = "route_not_active"
	SkipRouteRevisionChanged = "route_revision_changed_requires_approval"
)

// ErrInvalidReplay indicates a replay request that violates its input constraints.
var ErrInvalidReplay = errors.New("invalid replay request")

// ReplayInput selects DLQ entries to replay. Selection criteria are AND-ed, and none selects
// every open entry, one page at a time. An already replayed entry is selected only by its ID, so
// repeating a broad replay sends nothing twice.
type ReplayInput struct {
	Actor  string // authenticated caller, recorded on every replay
	Reason string // recorded on every replay, at most MaxReplayReasonLength characters
	DryRun bool   // preview without writing anything

	RouteID          *uuid.UUID
	CanonicalEventID *uuid.UUID
	DLQIDs           []uuid.UUID // at most MaxReplayDLQIDs
	From             *time.Time  // inclusive bound on the entry's created_at
	To               *time.Time  // inclusive bound on the entry's created_at
	Cursor           *Cursor
	Limit            int // 1..100; 0 selects 50

	// AllowRevisionUpgrade approves sending to the route's current revision when it has changed
	// since the original delivery was planned.
	AllowRevisionUpgrade bool
}

// ReplayPreviewItem describes one selected DLQ entry. It never holds payloads.
type ReplayPreviewItem struct {
	DLQEntryID         uuid.UUID  `json:"dlq_entry_id" format:"uuid" doc:"Selected DLQ entry."`
	OriginalDeliveryID uuid.UUID  `json:"original_delivery_id" format:"uuid" doc:"Dead-lettered delivery to replay."`
	RouteID            uuid.UUID  `json:"route_id" format:"uuid" doc:"Destination route."`
	CanonicalEventID   uuid.UUID  `json:"canonical_event_id" format:"uuid" doc:"Canonical event to deliver again."`
	OriginalRevision   int32      `json:"original_revision" doc:"Route revision of the original delivery."`
	TargetRevision     int32      `json:"target_revision" doc:"Route revision a replay sends to. It differs from original_revision only with approval."`
	Eligible           bool       `json:"eligible" doc:"True when the entry is, or would be, replayed."`
	SkipReason         string     `json:"skip_reason,omitempty" doc:"Why the entry is skipped: route_not_active or route_revision_changed_requires_approval."`
	ReplayDeliveryID   *uuid.UUID `json:"replay_delivery_id,omitempty" format:"uuid" doc:"New delivery created by an executed replay."`
}

// ReplayResult reports one page of a replay or its preview.
type ReplayResult struct {
	DryRun        bool                `json:"dry_run" doc:"True when nothing was written."`
	ReplayBatchID *uuid.UUID          `json:"replay_batch_id,omitempty" format:"uuid" doc:"Identifier shared by the created deliveries. Absent when none were created."`
	EligibleCount int                 `json:"eligible_count" doc:"Entries on this page that can be replayed."`
	ReplayedCount int                 `json:"replayed_count" doc:"Deliveries created. Always 0 in a dry run."`
	SkippedCount  int                 `json:"skipped_count" doc:"Entries on this page that were skipped."`
	Items         []ReplayPreviewItem `json:"items" doc:"Selected entries ordered by created_at DESC, id DESC."`
	NextCursor    string              `json:"next_cursor,omitempty" doc:"Opaque cursor token for the next page when has_more is true."`
	HasMore       bool                `json:"has_more" doc:"True when more matching entries exist beyond this page."`
}

// ReplayService replays dead-lettered deliveries for an authenticated operator.
type ReplayService interface {
	ReplayDLQ(ctx context.Context, tenantCtx db.TenantContext, in ReplayInput) (ReplayResult, error)
}

// PostgresReplayService implements ReplayService under bronze_app RLS via db.WithTenantTx.
type PostgresReplayService struct {
	pool  *pgxpool.Pool
	river *river.Client[pgx.Tx]
}

var _ ReplayService = (*PostgresReplayService)(nil)

// NewPostgresReplayService constructs a PostgresReplayService. An insert-only River client is enough.
func NewPostgresReplayService(pool *pgxpool.Pool, riverClient *river.Client[pgx.Tx]) (*PostgresReplayService, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if riverClient == nil {
		return nil, errors.New("river client must not be nil")
	}
	return &PostgresReplayService{pool: pool, river: riverClient}, nil
}

// replayCandidate is a selected DLQ entry with its original delivery and its route's current state.
type replayCandidate struct {
	ID                uuid.UUID
	CreatedAt         time.Time
	DeliveryID        uuid.UUID
	RouteID           uuid.UUID
	CanonicalEventID  uuid.UUID
	RouteRevision     int32
	RawEventID        uuid.UUID
	RawEventCreatedAt time.Time
	RouteStatus       string
	CurrentRevision   int32
	MaxAttempts       int32
}

// ReplayDLQ previews or replays one page of DLQ entries. Each replay is a new delivery naming its
// parent, so the original and every other destination keep their own history. All replays of a page
// commit together with their jobs.
func (s *PostgresReplayService) ReplayDLQ(ctx context.Context, tenantCtx db.TenantContext, in ReplayInput) (ReplayResult, error) {
	in.Actor, in.Reason = strings.TrimSpace(in.Actor), strings.TrimSpace(in.Reason)
	limit, err := in.validate()
	if err != nil {
		return ReplayResult{}, err
	}

	q := newListQuery(tenantCtx, `SELECT
  t.id, t.created_at, t.delivery_id, t.route_id, t.canonical_event_id,
  d.route_revision, d.raw_event_id, d.raw_event_created_at,
  r.status AS route_status, r.current_revision, r.max_attempts
FROM public.dlq_entries t
JOIN public.deliveries d ON d.id = t.delivery_id
JOIN public.routes r ON r.id = t.route_id`)
	if in.RouteID != nil {
		q.add(" AND t.route_id = ?", *in.RouteID)
	}
	if in.CanonicalEventID != nil {
		q.add(" AND t.canonical_event_id = ?", *in.CanonicalEventID)
	}
	if len(in.DLQIDs) > 0 {
		ids := make([]string, len(in.DLQIDs)) // text[] also works in pgx's simple protocol
		for i, id := range in.DLQIDs {
			ids[i] = id.String()
		}
		q.add(" AND t.id = ANY(?::text[]::uuid[])", ids)
	} else {
		q.add(" AND t.status = 'open'")
	}
	q.addWindow(in.From, in.To, in.Cursor, limit)
	if !in.DryRun {
		q.add(" FOR UPDATE OF t") // of two concurrent broad replays, only one may send an entry
	}

	result := ReplayResult{DryRun: in.DryRun}
	if err := db.WithTenantTx(ctx, s.pool, tenantCtx, func(ctx context.Context, tx pgx.Tx) error {
		candidates, err := collectList[replayCandidate](ctx, tx, q)
		if err != nil {
			return fmt.Errorf("select entries: %w", err)
		}
		candidates, result.NextCursor = trimPage(candidates, limit, func(c *replayCandidate) Cursor {
			return Cursor{Time: c.CreatedAt, ID: c.ID}
		})
		result.HasMore = result.NextCursor != ""

		batchID, err := db.NewID()
		if err != nil {
			return err
		}
		result.Items = make([]ReplayPreviewItem, len(candidates))
		for i := range candidates {
			c := &candidates[i]
			item := &result.Items[i]
			*item = c.preview(in.AllowRevisionUpgrade)
			if !item.Eligible {
				result.SkippedCount++
				continue
			}
			result.EligibleCount++
			if in.DryRun {
				continue
			}
			replayID, err := s.replay(ctx, tx, tenantCtx, in, c, batchID)
			if err != nil {
				return fmt.Errorf("entry %s: %w", c.ID, err)
			}
			item.ReplayDeliveryID = &replayID
			result.ReplayBatchID = &batchID
			result.ReplayedCount++
		}
		return nil
	}); err != nil {
		return ReplayResult{}, fmt.Errorf("replay dlq: %w", err)
	}
	return result, nil
}

func (in *ReplayInput) validate() (limit int, err error) {
	for name, value := range map[string]string{"actor": in.Actor, "reason": in.Reason} {
		if value == "" {
			return 0, fmt.Errorf("%w: %s is required", ErrInvalidReplay, name)
		}
		if !utf8.ValidString(value) || strings.Contains(value, "\x00") {
			return 0, fmt.Errorf("%w: %s must be valid text", ErrInvalidReplay, name)
		}
	}
	if utf8.RuneCountInString(in.Reason) > MaxReplayReasonLength {
		return 0, fmt.Errorf("%w: reason exceeds %d characters", ErrInvalidReplay, MaxReplayReasonLength)
	}
	if len(in.DLQIDs) > MaxReplayDLQIDs {
		return 0, fmt.Errorf("%w: more than %d dlq ids", ErrInvalidReplay, MaxReplayDLQIDs)
	}
	limit, err = ledger.NormalizePageLimit(in.Limit)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidReplay, err)
	}
	return limit, nil
}

func (c *replayCandidate) preview(allowRevisionUpgrade bool) ReplayPreviewItem {
	item := ReplayPreviewItem{
		DLQEntryID:         c.ID,
		OriginalDeliveryID: c.DeliveryID,
		RouteID:            c.RouteID,
		CanonicalEventID:   c.CanonicalEventID,
		OriginalRevision:   c.RouteRevision,
		TargetRevision:     c.CurrentRevision,
	}
	switch {
	case c.RouteStatus != routeActive:
		item.SkipReason = SkipRouteNotActive
	case c.CurrentRevision != c.RouteRevision && !allowRevisionUpgrade:
		item.SkipReason = SkipRouteRevisionChanged
	default:
		item.Eligible = true
	}
	return item
}

func (s *PostgresReplayService) replay(ctx context.Context, tx pgx.Tx, tenantCtx db.TenantContext,
	in ReplayInput, c *replayCandidate, batchID uuid.UUID,
) (uuid.UUID, error) {
	replayID, err := insertDelivery(ctx, tx, s.river, sqlcgen.InsertDeliveryIfNotExistsParams{
		TenantID:          tenantCtx.TenantID,
		Environment:       string(tenantCtx.Environment),
		RouteID:           c.RouteID,
		RouteRevision:     c.CurrentRevision, // equals the original revision unless the upgrade was approved
		CanonicalEventID:  c.CanonicalEventID,
		RawEventID:        c.RawEventID,
		RawEventCreatedAt: c.RawEventCreatedAt,
		Status:            statusPending,
		MaxAttempts:       c.MaxAttempts,
		ParentDeliveryID:  &c.DeliveryID,
		ReplayBatchID:     &batchID,
		ReplayActor:       in.Actor,
		ReplayReason:      in.Reason,
	})
	if err != nil {
		return uuid.Nil, err
	}
	if _, err := sqlcgen.New(tx).MarkDLQEntryReplayed(ctx, sqlcgen.MarkDLQEntryReplayedParams{
		ID: c.ID, LastReplayedBy: in.Actor, LastReplayReason: in.Reason,
	}); err != nil {
		return uuid.Nil, fmt.Errorf("mark replayed: %w", err)
	}
	return replayID, nil
}
