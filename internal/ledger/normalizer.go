package ledger

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/queue"
)

// principalConfirmedQuery reports whether an earlier event already settled the transaction, so a
// principal taken only from an authorization or capture can still be corrected.
const principalConfirmedQuery = `SELECT EXISTS (
  SELECT 1
  FROM public.ledger_entries
  WHERE tenant_id = $1
    AND environment = $2
    AND source_id = $3
    AND external_object_id = $4
    AND currency = $5::char(3)
    AND canonical_event_id <> $6
    AND entry_type IN ('capture', 'settlement')
    AND status = 'settled'
    AND NOT (entry_type = 'settlement' AND direction = 'debit')
)`

// lastAttemptQuery returns when the latest authorization or failure among earlier events occurred.
// It must select the entries applySingleEntry treats as attempts.
const lastAttemptQuery = `SELECT COALESCE(max(occurred_at), to_timestamp(0))
FROM public.ledger_entries
WHERE tenant_id = $1
  AND environment = $2
  AND source_id = $3
  AND external_object_id = $4
  AND canonical_event_id <> $5
  AND entry_type NOT IN ('refund', 'dispute', 'fee')
  AND status IN ('authorized', 'failed')`

// DeliveryPlanner plans durable outbound deliveries for a newly persisted canonical event
// inside the same PostgreSQL transaction as canonical_events and transactions.
// entries holds every ledger entry the event normalized to. An entry whose movement another
// event already recorded was not persisted, so its ID and CanonicalEventID are uuid.Nil.
type DeliveryPlanner interface {
	PlanDeliveries(
		ctx context.Context,
		tx pgx.Tx,
		tenantCtx db.TenantContext,
		event domain.CanonicalEvent,
		entries []domain.LedgerEntry,
	) error
}

// Normalizer executes single-transaction raw_event -> canonical_events -> ledger_entries ->
// transactions projection -> optional delivery planning inside db.WithTenantTx.
type Normalizer struct {
	pool     *pgxpool.Pool
	registry *adapter.Registry
	planner  DeliveryPlanner
}

// NormalizerOption configures optional behavior on Normalizer.
type NormalizerOption func(*Normalizer)

// WithDeliveryPlanner attaches a transactional DeliveryPlanner invoked inside
// NormalizeRawEvent's PostgreSQL transaction right after canonical persistence.
func WithDeliveryPlanner(planner DeliveryPlanner) NormalizerOption {
	return func(n *Normalizer) { n.planner = planner }
}

// NewNormalizer constructs a transactional Normalizer.
func NewNormalizer(pool *pgxpool.Pool, registry *adapter.Registry, opts ...NormalizerOption) (*Normalizer, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if registry == nil {
		return nil, errors.New("adapter registry must not be nil")
	}
	n := &Normalizer{pool: pool, registry: registry}
	for _, opt := range opts {
		opt(n)
	}
	return n, nil
}

// NormalizeRawEvent normalizes a persisted raw_events row atomically under tenant RLS.
//   - Duplicate River redeliveries short-circuit cleanly via canonical_events
//     UNIQUE (tenant_id, raw_event_id) ON CONFLICT DO NOTHING.
//   - Deterministic unparseable/invalid payloads cancel the River job cleanly via
//     river.JobCancel so they are preserved for inspection without retry loops.
func (n *Normalizer) NormalizeRawEvent(ctx context.Context, args queue.NormalizeRawEventArgs) error {
	env, err := db.ParseEnvironment(args.Environment)
	if err != nil {
		return river.JobCancel(fmt.Errorf("invalid job environment %q: %w", args.Environment, err))
	}
	if args.TenantID == uuid.Nil || args.SourceID == uuid.Nil || args.RawEventID == uuid.Nil || args.RawEventCreatedAt.IsZero() {
		return river.JobCancel(errors.New("normalize job missing required identifiers"))
	}

	tenantCtx := db.TenantContext{
		TenantID:    args.TenantID,
		Environment: env,
	}

	return db.WithTenantTx(ctx, n.pool, tenantCtx, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)

		rawRow, rawErr := q.GetRawEventByKey(txCtx, sqlcgen.GetRawEventByKeyParams{
			CreatedAt: args.RawEventCreatedAt,
			ID:        args.RawEventID,
		})
		if rawErr != nil {
			if errors.Is(rawErr, pgx.ErrNoRows) {
				return river.JobCancel(fmt.Errorf("raw_event %s not found in tenant scope", args.RawEventID))
			}
			return fmt.Errorf("load raw_event %s: %w", args.RawEventID, rawErr)
		}

		srcRow, srcErr := q.GetSourceByID(txCtx, rawRow.SourceID)
		if srcErr != nil {
			if errors.Is(srcErr, pgx.ErrNoRows) {
				return river.JobCancel(fmt.Errorf("source %s not found in tenant scope", rawRow.SourceID))
			}
			return fmt.Errorf("load source %s: %w", rawRow.SourceID, srcErr)
		}

		if rawRow.Provider != srcRow.Provider {
			return river.JobCancel(fmt.Errorf("raw_event provider %q does not match source provider %q", rawRow.Provider, srcRow.Provider))
		}
		provider := srcRow.Provider

		normRes, normErr := n.registry.NormalizeAndValidate(txCtx, provider, adapter.NormalizeInput{
			TenantID:          args.TenantID,
			Environment:       env,
			SourceID:          rawRow.SourceID,
			RawEventID:        rawRow.ID,
			RawEventCreatedAt: rawRow.CreatedAt,
			ExternalEventID:   rawRow.ExternalEventID,
			ProviderEventType: rawRow.ProviderEventType,
			RawBody:           rawRow.Payload,
			SourceConfig:      srcRow.Config,
		})
		if normErr != nil {
			if isDeterministicNormalizationError(normErr) {
				logging.FromContext(txCtx).WarnContext(txCtx, "canceling normalization job for unparseable payload",
					slog.String("tenant_id", args.TenantID.String()),
					slog.String("environment", string(env)),
					slog.String("source_id", rawRow.SourceID.String()),
					slog.String("raw_event_id", rawRow.ID.String()),
					slog.String("provider", provider),
					slog.String("error", normErr.Error()),
				)
				return river.JobCancel(normErr)
			}
			return fmt.Errorf("normalize raw_event %s: %w", rawRow.ID, normErr)
		}

		canonicalEventID, idErr := db.NewID()
		if idErr != nil {
			return fmt.Errorf("generate canonical_event id: %w", idErr)
		}

		eventMeta := normalizeJSONObject(normRes.Event.Metadata)
		_, insErr := q.InsertCanonicalEvent(txCtx, sqlcgen.InsertCanonicalEventParams{
			ID:                canonicalEventID,
			TenantID:          normRes.Event.TenantID,
			Environment:       string(normRes.Event.Environment),
			SourceID:          normRes.Event.SourceID,
			RawEventID:        normRes.Event.RawEventID,
			RawEventCreatedAt: normRes.Event.RawEventCreatedAt.UTC(),
			Provider:          normRes.Event.Provider,
			ProviderEventType: normRes.Event.ProviderEventType,
			ExternalEventID:   normRes.Event.ExternalEventID,
			EventType:         string(normRes.Event.EventType),
			ExternalObjectID:  normRes.Event.ExternalObjectID,
			OccurredAt:        normRes.Event.OccurredAt.UTC(),
			Data:              normRes.Event.Data,
			Metadata:          eventMeta,
		})
		if insErr != nil {
			if errors.Is(insErr, pgx.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("insert canonical_event: %w", insErr)
		}

		insertedEntries := make([]domain.LedgerEntry, 0, len(normRes.LedgerEntries))
		for i := range normRes.LedgerEntries {
			entry := normRes.LedgerEntries[i]
			entryID, eIDErr := db.NewID()
			if eIDErr != nil {
				return fmt.Errorf("generate ledger_entry id: %w", eIDErr)
			}
			entry.ID = entryID
			entry.CanonicalEventID = canonicalEventID

			if _, leErr := q.InsertLedgerEntry(txCtx, sqlcgen.InsertLedgerEntryParams{
				ID:               entry.ID,
				TenantID:         entry.TenantID,
				Environment:      string(entry.Environment),
				SourceID:         entry.SourceID,
				CanonicalEventID: canonicalEventID,
				ExternalObjectID: entry.ExternalObjectID,
				EntryType:        string(entry.EntryType),
				Direction:        string(entry.Direction),
				AmountMinor:      entry.AmountMinor,
				Currency:         string(entry.Currency),
				Status:           string(entry.Status),
				OccurredAt:       entry.OccurredAt.UTC(),
				Metadata:         normalizeJSONObject(entry.Metadata),
				MovementKey:      entry.MovementKey,
			}); leErr != nil {
				if errors.Is(leErr, pgx.ErrNoRows) {
					// Another event already recorded this movement_key.
					continue
				}
				return fmt.Errorf("insert ledger_entries[%d]: %w", i, leErr)
			}
			insertedEntries = append(insertedEntries, entry)
			normRes.LedgerEntries[i] = entry // the planner needs the persisted IDs
		}

		if len(insertedEntries) > 0 {
			if projErr := projectTransactions(txCtx, tx, tenantCtx, rawRow.SourceID, provider, canonicalEventID, insertedEntries); projErr != nil {
				return projErr
			}
		}

		if n.planner == nil {
			return nil
		}
		persistedEvent := normRes.Event
		persistedEvent.ID = canonicalEventID
		persistedEvent.RawEventCreatedAt = persistedEvent.RawEventCreatedAt.UTC()
		persistedEvent.OccurredAt = persistedEvent.OccurredAt.UTC()
		persistedEvent.Metadata = eventMeta
		// Events without ledger entries are planned too, so routes can subscribe to non-financial events.
		if planErr := n.planner.PlanDeliveries(txCtx, tx, tenantCtx, persistedEvent, normRes.LedgerEntries); planErr != nil {
			return fmt.Errorf("plan deliveries for canonical_event %s: %w", canonicalEventID, planErr)
		}
		return nil
	})
}

func projectTransactions(
	ctx context.Context,
	tx pgx.Tx,
	tenantCtx db.TenantContext,
	sourceID uuid.UUID,
	provider string,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) error {
	q := sqlcgen.New(tx)

	grouped := make(map[string][]domain.LedgerEntry, 1)
	for i := range entries {
		key := entries[i].ExternalObjectID
		grouped[key] = append(grouped[key], entries[i])
	}

	objectIDs := make([]string, 0, len(grouped))
	for objID := range grouped {
		objectIDs = append(objectIDs, objID)
	}
	slices.Sort(objectIDs)

	for _, objID := range objectIDs {
		objEntries := grouped[objID]
		txID, idErr := db.NewID()
		if idErr != nil {
			return fmt.Errorf("generate transaction id: %w", idErr)
		}

		initState, initErr := InitTransactionState(txID, provider, canonicalEventID, objEntries)
		if initErr != nil {
			return fmt.Errorf("init transaction projection for %q: %w", objID, initErr)
		}
		if totalsErr := refreshCumulativeTotals(ctx, q, &initState); totalsErr != nil {
			return totalsErr
		}

		_, insErr := q.InsertTransactionIfNotExists(ctx, sqlcgen.InsertTransactionIfNotExistsParams{
			ID:                   initState.ID,
			TenantID:             initState.TenantID,
			Environment:          initState.Environment,
			SourceID:             initState.SourceID,
			Provider:             initState.Provider,
			ExternalObjectID:     initState.ExternalObjectID,
			Direction:            string(initState.Direction),
			AmountMinor:          initState.AmountMinor,
			Currency:             string(initState.Currency),
			Status:               string(initState.Status),
			RefundedAmountMinor:  initState.RefundedAmountMinor,
			DisputedAmountMinor:  initState.DisputedAmountMinor,
			LastCanonicalEventID: initState.LastCanonicalEventID,
			FirstOccurredAt:      initState.FirstOccurredAt,
			LastOccurredAt:       initState.LastOccurredAt,
			Metadata:             normalizeJSONObject(initState.Metadata),
		})
		if insErr == nil {
			continue
		}
		if !errors.Is(insErr, pgx.ErrNoRows) {
			return fmt.Errorf("insert transaction projection for %q: %w", objID, insErr)
		}

		lockedRow, lockErr := q.GetTransactionForUpdate(ctx, sqlcgen.GetTransactionForUpdateParams{
			TenantID:         tenantCtx.TenantID,
			Environment:      string(tenantCtx.Environment),
			SourceID:         sourceID,
			ExternalObjectID: objID,
		})
		if lockErr != nil {
			return fmt.Errorf("lock transaction %q for update: %w", objID, lockErr)
		}

		currentState := TransactionState{
			ID:                   lockedRow.ID,
			TenantID:             lockedRow.TenantID,
			Environment:          lockedRow.Environment,
			SourceID:             lockedRow.SourceID,
			Provider:             lockedRow.Provider,
			ExternalObjectID:     lockedRow.ExternalObjectID,
			Direction:            domain.Direction(lockedRow.Direction),
			AmountMinor:          lockedRow.AmountMinor,
			Currency:             domain.Currency(lockedRow.Currency),
			Status:               domain.TransactionStatus(lockedRow.Status),
			RefundedAmountMinor:  lockedRow.RefundedAmountMinor,
			DisputedAmountMinor:  lockedRow.DisputedAmountMinor,
			LastCanonicalEventID: lockedRow.LastCanonicalEventID,
			FirstOccurredAt:      lockedRow.FirstOccurredAt.UTC(),
			LastOccurredAt:       lockedRow.LastOccurredAt.UTC(),
			Metadata:             normalizeJSONObject(lockedRow.Metadata),
		}
		if currentState.Status == domain.StatusReversed {
			if confErr := tx.QueryRow(ctx, principalConfirmedQuery,
				tenantCtx.TenantID, string(tenantCtx.Environment), sourceID, objID, string(currentState.Currency), canonicalEventID,
			).Scan(&currentState.PrincipalConfirmed); confErr != nil {
				return fmt.Errorf("check confirmed principal for transaction %q: %w", objID, confErr)
			}
		}
		if isAttemptStatus(currentState.Status) {
			if attErr := tx.QueryRow(ctx, lastAttemptQuery,
				tenantCtx.TenantID, string(tenantCtx.Environment), sourceID, objID, canonicalEventID,
			).Scan(&currentState.LastAttemptAt); attErr != nil {
				return fmt.Errorf("find last attempt for transaction %q: %w", objID, attErr)
			}
		}

		nextState, projErr := ApplyLedgerEntries(currentState, canonicalEventID, objEntries)
		if projErr != nil {
			return fmt.Errorf("apply ledger entries to transaction %q: %w", objID, projErr)
		}

		if totalsErr := refreshCumulativeTotals(ctx, q, &nextState); totalsErr != nil {
			return totalsErr
		}

		if _, updErr := q.UpdateTransactionProjection(ctx, sqlcgen.UpdateTransactionProjectionParams{
			ID:                   nextState.ID,
			Direction:            string(nextState.Direction),
			AmountMinor:          nextState.AmountMinor,
			Currency:             string(nextState.Currency),
			Status:               string(nextState.Status),
			RefundedAmountMinor:  nextState.RefundedAmountMinor,
			DisputedAmountMinor:  nextState.DisputedAmountMinor,
			LastCanonicalEventID: nextState.LastCanonicalEventID,
			FirstOccurredAt:      nextState.FirstOccurredAt,
			LastOccurredAt:       nextState.LastOccurredAt,
			Metadata:             normalizeJSONObject(nextState.Metadata),
		}); updErr != nil {
			return fmt.Errorf("update transaction projection %q: %w", objID, updErr)
		}
	}

	return nil
}

// refreshCumulativeTotals recomputes the cumulative totals from every persisted ledger
// entry, so the result does not depend on event arrival order.
func refreshCumulativeTotals(ctx context.Context, q *sqlcgen.Queries, state *TransactionState) error {
	totals, err := q.ComputeTransactionCumulativeTotals(ctx, sqlcgen.ComputeTransactionCumulativeTotalsParams{
		TenantID:         state.TenantID,
		Environment:      state.Environment,
		SourceID:         state.SourceID,
		ExternalObjectID: state.ExternalObjectID,
		Currency:         string(state.Currency),
	})
	if err != nil {
		if isPostgresNumericOverflow(err) {
			return river.JobCancel(fmt.Errorf("cumulative totals overflow for transaction %q: %w", state.ExternalObjectID, err))
		}
		return fmt.Errorf("compute cumulative totals for transaction %q: %w", state.ExternalObjectID, err)
	}
	if err := applyCumulativeTotals(state, CumulativeTotals(totals)); err != nil {
		return river.JobCancel(fmt.Errorf("apply cumulative totals to transaction %q: %w", state.ExternalObjectID, err))
	}
	return nil
}

func isPostgresNumericOverflow(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "22003"
}

func isDeterministicNormalizationError(err error) bool {
	return errors.Is(err, adapter.ErrUnparseablePayload) ||
		errors.Is(err, adapter.ErrInvalidPayload) ||
		errors.Is(err, adapter.ErrInvalidSourceConfig) ||
		errors.Is(err, adapter.ErrUnknownProvider) ||
		errors.Is(err, domain.ErrInvalidCanonicalEvent) ||
		errors.Is(err, domain.ErrInvalidLedgerEntry) ||
		errors.Is(err, domain.ErrAmountOverflow)
}
