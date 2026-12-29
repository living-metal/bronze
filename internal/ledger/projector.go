// Package ledger implements single-transaction raw-event normalization into
// append-only canonical_events and ledger_entries, monotonic transaction state
// projection under SELECT ... FOR UPDATE, Beryl observation export mapping and
// tenant-scoped cursor-paginated queries.
package ledger

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/domain"
)

// TransactionState represents the projected current state of a single financial
// transaction scoped to (tenant_id, environment, source_id, external_object_id).
type TransactionState struct {
	ID                   uuid.UUID
	TenantID             uuid.UUID
	Environment          string
	SourceID             uuid.UUID
	Provider             string
	ExternalObjectID     string
	Direction            domain.Direction
	AmountMinor          int64
	Currency             domain.Currency
	Status               domain.TransactionStatus
	RefundedAmountMinor  int64
	DisputedAmountMinor  int64
	LastCanonicalEventID uuid.UUID
	FirstOccurredAt      time.Time
	LastOccurredAt       time.Time
	Metadata             json.RawMessage

	// PrincipalConfirmed reports whether a settled payment entry has fixed AmountMinor for good.
	// It is derived from ledger_entries, never persisted, and is only consulted once Status is
	// reversed.
	PrincipalConfirmed bool

	// LastAttemptAt is when the latest authorization or failure occurred. It is derived from
	// ledger_entries, never persisted, and is only consulted while Status is authorized or failed.
	LastAttemptAt time.Time
}

// CumulativeTotals holds facts derived from every persisted ledger entry of one transaction, so
// they do not depend on event arrival order. Its fields mirror the sqlcgen totals row.
type CumulativeTotals struct {
	RefundedAmountMinor  int64
	DisputedAmountMinor  int64
	ReturnedAmountMinor  int64
	HasLostDispute       bool
	HasPaidPayout        bool
	HasFailedPayout      bool
	HasSettledPrincipal  bool
	HasReversedPrincipal bool
}

// InitTransactionState builds the initial projected TransactionState from the first
// batch of ledger entries observed for a given external_object_id.
func InitTransactionState(
	txID uuid.UUID,
	provider string,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) (TransactionState, error) {
	if len(entries) == 0 {
		return TransactionState{}, errors.New("cannot initialize transaction projection from empty ledger entries")
	}

	seed := entries[0]
	for i := range entries {
		if entries[i].EntryType != domain.EntryFee {
			seed = entries[i]
			break
		}
	}

	state := TransactionState{
		ID:                   txID,
		TenantID:             seed.TenantID,
		Environment:          string(seed.Environment),
		SourceID:             seed.SourceID,
		Provider:             provider,
		ExternalObjectID:     seed.ExternalObjectID,
		Direction:            transactionDirection(seed),
		AmountMinor:          0,
		Currency:             seed.Currency,
		Status:               "",
		LastCanonicalEventID: canonicalEventID,
		FirstOccurredAt:      seed.OccurredAt.UTC(),
		LastOccurredAt:       seed.OccurredAt.UTC(),
		Metadata:             normalizeJSONObject(seed.Metadata),
	}

	if err := applyLedgerEntries(&state, canonicalEventID, entries); err != nil {
		return TransactionState{}, err
	}
	return state, nil
}

// ApplyLedgerEntries projects one or more immutable ledger entries from a single
// canonical event onto an existing locked TransactionState with monotonic state-rank
// guards. Cumulative refund/dispute totals are applied separately by applyCumulativeTotals.
func ApplyLedgerEntries(
	current TransactionState,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) (TransactionState, error) {
	next := current
	if err := applyLedgerEntries(&next, canonicalEventID, entries); err != nil {
		return TransactionState{}, err
	}
	return next, nil
}

func applyLedgerEntries(
	state *TransactionState,
	canonicalEventID uuid.UUID,
	entries []domain.LedgerEntry,
) error {
	for i := range entries {
		if entries[i].EntryType == domain.EntryFee {
			continue
		}
		if err := applySingleEntry(state, canonicalEventID, entries[i]); err != nil {
			return err
		}
	}
	for i := range entries {
		if entries[i].EntryType != domain.EntryFee {
			continue
		}
		if err := applySingleEntry(state, canonicalEventID, entries[i]); err != nil {
			return err
		}
	}
	return nil
}

func applySingleEntry(
	state *TransactionState,
	canonicalEventID uuid.UUID,
	entry domain.LedgerEntry,
) error {
	occurredAt := entry.OccurredAt.UTC()
	if state.FirstOccurredAt.IsZero() || occurredAt.Before(state.FirstOccurredAt) {
		state.FirstOccurredAt = occurredAt
	}
	newerTimestamp := state.LastOccurredAt.IsZero() || !occurredAt.Before(state.LastOccurredAt)
	if newerTimestamp {
		state.LastOccurredAt = occurredAt
	}

	if entry.EntryType == domain.EntryFee {
		if state.Status == "" {
			state.Status = domain.StatusPending
			state.LastCanonicalEventID = canonicalEventID
		} else if newerTimestamp {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil
	}

	if err := entry.EntryType.Validate(); err != nil {
		return err
	}

	prevStatus := state.Status
	placeholder := isUnanchoredPlaceholder(state)
	reduction := isPrincipalReduction(entry)
	newest, staleAttempt := newerTimestamp, false
	if isAttemptStatus(entry.Status) && !reduction {
		// A payment can be retried after a failure, so the latest authorization or failure counts,
		// whatever else has happened since. A failure wins a tie against an authorization; between
		// two equal-status attempts at the same timestamp, higher amount then higher charge_id wins.
		if isAttemptStatus(prevStatus) {
			switch {
			case occurredAt.After(state.LastAttemptAt):
				newest = true
			case occurredAt.Before(state.LastAttemptAt):
				newest = false
			case entry.Status != prevStatus:
				newest = entry.Status == domain.StatusFailed
			case entry.AmountMinor != state.AmountMinor:
				newest = entry.AmountMinor > state.AmountMinor
			default:
				newest = metadataChargeID(entry.Metadata) > metadataChargeID(state.Metadata)
			}
			staleAttempt = !newest
		}
		if occurredAt.After(state.LastAttemptAt) {
			state.LastAttemptAt = occurredAt
		}
	}
	if !staleAttempt {
		state.Status = nextStatus(prevStatus, entry)
	}
	statusChanged := state.Status != prevStatus
	applied := statusChanged || newest

	if reduction {
		if placeholder && entry.Currency != state.Currency {
			state.Currency = entry.Currency
			state.Direction = transactionDirection(entry)
			applied = true
		}
		if applied || (entry.Currency == state.Currency && entry.AmountMinor > 0) {
			state.LastCanonicalEventID = canonicalEventID
		}
		return nil
	}

	if placeholder && entry.AmountMinor > 0 {
		state.Currency = entry.Currency
	}
	if setsPrincipal(state, prevStatus, entry, applied) {
		state.Metadata = normalizeJSONObject(entry.Metadata)
		state.AmountMinor = entry.AmountMinor
		state.Direction = transactionDirection(entry)
		state.PrincipalConfirmed = state.PrincipalConfirmed || confirmsPrincipal(entry)
		applied = true
	}
	if applied {
		state.LastCanonicalEventID = canonicalEventID
	}
	return nil
}

// nextStatus returns the projected status after entry. A refund, dispute or returned payment says
// nothing about whether the original payment was captured, so it may only reverse the transaction. A
// lost dispute reverses it only when the cumulative totals cover the principal (applyCumulativeTotals).
func nextStatus(current domain.TransactionStatus, entry domain.LedgerEntry) domain.TransactionStatus {
	if entry.EntryType == domain.EntryRefund || entry.EntryType == domain.EntryDispute || isReturnedPayment(entry) {
		if entry.Status != domain.StatusReversed || isLostDispute(entry) {
			if current == "" {
				return domain.StatusPending
			}
			return current
		}
	}
	if domain.CanTransition(current, entry.Status) {
		return entry.Status
	}
	return current
}

// setsPrincipal reports whether entry supplies the transaction's principal amount and direction.
func setsPrincipal(state *TransactionState, prevStatus domain.TransactionStatus, entry domain.LedgerEntry, applied bool) bool {
	if entry.Currency != state.Currency {
		return false
	}
	if state.AmountMinor == 0 {
		return true
	}
	if entry.AmountMinor == 0 {
		return false
	}
	if (entry.EntryType == domain.EntryTransfer || entry.EntryType == domain.EntryPayout) && entry.Direction != state.Direction {
		return false
	}
	if prevStatus == domain.StatusReversed {
		// A full refund can arrive before the capture, and then the settlement, that fix the principal.
		return !state.PrincipalConfirmed && (entry.Status == domain.StatusCaptured || confirmsPrincipal(entry))
	}
	return applied && !prevStatus.IsTerminal() && domain.CanTransition(prevStatus, entry.Status)
}

// confirmsPrincipal must match the predicate in principalConfirmedQuery.
func confirmsPrincipal(entry domain.LedgerEntry) bool {
	return (entry.EntryType == domain.EntryCapture || entry.EntryType == domain.EntrySettlement) &&
		entry.Status == domain.StatusSettled && !isReturnedPayment(entry)
}

// isAttemptStatus reports whether status is the outcome of one attempt to authorize a payment.
func isAttemptStatus(status domain.TransactionStatus) bool {
	return status == domain.StatusAuthorized || status == domain.StatusFailed
}

// applyCumulativeTotals records the ledger-derived refund and dispute totals, then settles the
// questions a single entry cannot answer:
//   - a payout that was both paid and failed is reversed;
//   - a payment is reversed once refunds, or refunds plus a lost dispute, cover its principal;
//   - a reversed payment is settled again when the ledger shows that returned money does not cover it
//     and that the payment itself was not reversed.
//
// domain.CanTransition keeps reversed absorbing, so only this function may leave it. Every input is
// a fact about the whole ledger, never about the current batch, so arrival order does not matter.
func applyCumulativeTotals(state *TransactionState, totals CumulativeTotals) error {
	state.RefundedAmountMinor = totals.RefundedAmountMinor
	state.DisputedAmountMinor = totals.DisputedAmountMinor

	if totals.HasPaidPayout && totals.HasFailedPayout {
		state.Status = domain.StatusReversed
		return nil
	}
	if state.AmountMinor == 0 {
		return nil
	}
	refundAndReturn, err := domain.CheckedAddInt64(totals.RefundedAmountMinor, totals.ReturnedAmountMinor)
	if err != nil {
		return fmt.Errorf("refunded plus returned total: %w", err)
	}
	returned, err := domain.CheckedAddInt64(totals.DisputedAmountMinor, refundAndReturn)
	if err != nil {
		return fmt.Errorf("disputed plus refunded and returned total: %w", err)
	}

	// The refund or return that completes a full reversal can arrive before earlier partial ones,
	// so cumulative totals must be able to reverse a settled payment without a reversed entry in
	// this batch.
	// shortcut: assumes one principal per external_object_id; sum distinct sales if installments share an ID.
	covered := (totals.HasLostDispute && returned >= state.AmountMinor) ||
		(totals.HasSettledPrincipal && refundAndReturn >= state.AmountMinor)
	switch {
	case covered && domain.CanTransition(state.Status, domain.StatusReversed):
		state.Status = domain.StatusReversed
	case !covered && state.Status == domain.StatusReversed &&
		totals.HasSettledPrincipal && !totals.HasReversedPrincipal:
		state.Status = domain.StatusSettled
	}
	return nil
}

func metadataChargeID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var meta struct {
		ChargeID string `json:"charge_id"`
	}
	if json.Unmarshal(raw, &meta) != nil {
		return ""
	}
	return meta.ChargeID
}

// isPrincipalReduction reports whether entry returns money against an existing transaction
// instead of describing its principal. Every reversed entry does.
func isPrincipalReduction(entry domain.LedgerEntry) bool {
	return entry.EntryType == domain.EntryRefund ||
		entry.EntryType == domain.EntryDispute ||
		entry.Status == domain.StatusReversed ||
		isReturnedPayment(entry) ||
		isTransferReversalEntry(entry)
}

// isReturnedPayment reports whether entry gives an incoming payment back. A settlement only ever
// describes an incoming payment, so a debit is its return.
func isReturnedPayment(entry domain.LedgerEntry) bool {
	return entry.EntryType == domain.EntrySettlement && entry.Direction == domain.DirectionDebit
}

// transactionDirection returns the direction of the transaction entry belongs to, which for
// refunds, disputes, returned payments, transfer reversals, failed payouts and failed outbound
// payments differs from the entry's own.
func transactionDirection(entry domain.LedgerEntry) domain.Direction {
	switch {
	case entry.EntryType == domain.EntryRefund || entry.EntryType == domain.EntryDispute || entry.EntryType == domain.EntrySettlement:
		return domain.DirectionCredit
	case isTransferReversalEntry(entry) || isPayoutFailureCredit(entry) || isOutboundTransferFailureCredit(entry):
		return domain.DirectionDebit
	default:
		return entry.Direction
	}
}

func isLostDispute(entry domain.LedgerEntry) bool {
	if entry.EntryType != domain.EntryDispute || len(entry.Metadata) == 0 {
		return false
	}
	var meta struct {
		Outcome string `json:"dispute_outcome"`
	}
	return json.Unmarshal(entry.Metadata, &meta) == nil && meta.Outcome == "lost"
}

func isPayoutFailureCredit(entry domain.LedgerEntry) bool {
	return entry.EntryType == domain.EntryPayout &&
		entry.Direction == domain.DirectionCredit &&
		(entry.Status == domain.StatusFailed || entry.Status == domain.StatusCanceled)
}

// isOutboundTransferFailureCredit reports whether entry returns money from an outgoing Treasury
// payment. A failed treasury.inbound_transfer is also a credit, but its transaction is one too.
func isOutboundTransferFailureCredit(entry domain.LedgerEntry) bool {
	if entry.EntryType != domain.EntryTransfer || entry.Direction != domain.DirectionCredit ||
		(entry.Status != domain.StatusFailed && entry.Status != domain.StatusCanceled) || len(entry.Metadata) == 0 {
		return false
	}
	var meta struct {
		ProviderObject string `json:"provider_object"`
	}
	return json.Unmarshal(entry.Metadata, &meta) == nil && meta.ProviderObject == "treasury.outbound_payment"
}

func isUnanchoredPlaceholder(state *TransactionState) bool {
	return state.AmountMinor == 0 &&
		state.RefundedAmountMinor == 0 &&
		state.DisputedAmountMinor == 0 &&
		(state.Status == "" || state.Status == domain.StatusPending)
}

func isTransferReversalEntry(entry domain.LedgerEntry) bool {
	if entry.EntryType != domain.EntryTransfer || entry.Direction != domain.DirectionCredit {
		return false
	}
	if entry.Status == domain.StatusReversed {
		return true
	}
	if len(entry.Metadata) == 0 {
		return false
	}
	var meta struct {
		ReversalID         json.RawMessage `json:"reversal_id"`
		ReversedTotalMinor json.RawMessage `json:"reversed_total_minor"`
	}
	if err := json.Unmarshal(entry.Metadata, &meta); err != nil {
		return false
	}
	return len(meta.ReversalID) > 0 || len(meta.ReversedTotalMinor) > 0
}

func normalizeJSONObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}
