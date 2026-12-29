package ledger

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
)

func TestProjectorMonotonicTransitionsAndOutOfOrderEvents(t *testing.T) {
	t.Parallel()

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	txID := uuid.Must(uuid.NewV7())
	baseTime := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

	makeEntry := func(entryType domain.EntryType, dir domain.Direction, amt int64, status domain.TransactionStatus, offset time.Duration) domain.LedgerEntry {
		return domain.LedgerEntry{
			TenantID:         tenantID,
			Environment:      db.EnvSandbox,
			SourceID:         sourceID,
			ExternalObjectID: "ch_017",
			EntryType:        entryType,
			Direction:        dir,
			AmountMinor:      amt,
			Currency:         domain.CurrencyUSD,
			Status:           status,
			OccurredAt:       baseTime.Add(offset),
		}
	}

	// 1. Out-of-order refund arrives BEFORE settlement; the payment stays pending until the late settlement supplies principal.
	ev1 := uuid.Must(uuid.NewV7())
	st, err := InitTransactionState(txID, "stripe", ev1, []domain.LedgerEntry{
		makeEntry(domain.EntryRefund, domain.DirectionDebit, 500, domain.StatusSettled, 2*time.Minute),
	})
	if err != nil {
		t.Fatalf("InitTransactionState(out-of-order refund) error = %v", err)
	}
	if st.Direction != domain.DirectionCredit || st.AmountMinor != 0 || st.Status != domain.StatusPending {
		t.Fatalf("unexpected initial out-of-order refund state: %+v", st)
	}

	ev2 := uuid.Must(uuid.NewV7())
	st, err = ApplyLedgerEntries(st, ev2, []domain.LedgerEntry{
		makeEntry(domain.EntrySettlement, domain.DirectionCredit, 2450, domain.StatusSettled, 0),
		makeEntry(domain.EntryFee, domain.DirectionDebit, 75, domain.StatusSettled, 0),
	})
	if err != nil {
		t.Fatalf("ApplyLedgerEntries(late settlement + fee) error = %v", err)
	}
	if st.AmountMinor != 2450 || st.Status != domain.StatusSettled {
		t.Fatalf("unexpected state after late settlement: %+v", st)
	}
	if !st.FirstOccurredAt.Equal(baseTime) || !st.LastOccurredAt.Equal(baseTime.Add(2*time.Minute)) {
		t.Fatalf("unexpected timestamps: first=%s last=%s", st.FirstOccurredAt, st.LastOccurredAt)
	}

	// 2. Stale pending/authorized/failed/canceled events NEVER regress settled status or overwrite principal.
	for _, stale := range []domain.LedgerEntry{
		makeEntry(domain.EntryAuthorization, domain.DirectionCredit, 1000, domain.StatusPending, -time.Minute),
		makeEntry(domain.EntryAuthorization, domain.DirectionCredit, 1000, domain.StatusAuthorized, 3*time.Minute),
		makeEntry(domain.EntryAuthorization, domain.DirectionCredit, 1000, domain.StatusFailed, 4*time.Minute),
		makeEntry(domain.EntryAuthorization, domain.DirectionCredit, 1000, domain.StatusCanceled, 5*time.Minute),
	} {
		st, err = ApplyLedgerEntries(st, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{stale})
		if err != nil {
			t.Fatalf("ApplyLedgerEntries(stale %s) error = %v", stale.Status, err)
		}
		if st.Status != domain.StatusSettled || st.AmountMinor != 2450 {
			t.Fatalf("stale %s regressed projection: status=%s amount=%d", stale.Status, st.Status, st.AmountMinor)
		}
	}

	// 3. Dual-subscription settlement (both payment_intent.succeeded and charge.succeeded) never doubles AmountMinor.
	st, err = ApplyLedgerEntries(st, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(domain.EntrySettlement, domain.DirectionCredit, 2450, domain.StatusSettled, 6*time.Minute),
	})
	if err != nil {
		t.Fatalf("ApplyLedgerEntries(duplicate settlement) error = %v", err)
	}
	if st.AmountMinor != 2450 {
		t.Fatalf("dual settlement altered principal to %d, want 2450", st.AmountMinor)
	}

	// 4. Full refund advances settled -> reversed, and subsequent settled/canceled events never regress reversed.
	st, err = ApplyLedgerEntries(st, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(domain.EntryRefund, domain.DirectionDebit, 1950, domain.StatusReversed, 7*time.Minute),
	})
	if err != nil {
		t.Fatalf("ApplyLedgerEntries(full refund) error = %v", err)
	}
	if st.Status != domain.StatusReversed {
		t.Fatalf("full refund status = %s, want reversed", st.Status)
	}

	st, err = ApplyLedgerEntries(st, uuid.Must(uuid.NewV7()), []domain.LedgerEntry{
		makeEntry(domain.EntrySettlement, domain.DirectionCredit, 9999, domain.StatusSettled, 8*time.Minute),
	})
	if err != nil {
		t.Fatalf("ApplyLedgerEntries(post-reversed settlement) error = %v", err)
	}
	if st.Status != domain.StatusReversed || st.AmountMinor != 2450 {
		t.Fatalf("reversed projection regressed: status=%s amount=%d", st.Status, st.AmountMinor)
	}
}

// projectorEvent is one canonical event's entry in a projection sequence.
type projectorEvent struct {
	entryType domain.EntryType
	direction domain.Direction
	amount    int64
	status    domain.TransactionStatus
	metadata  string
	offset    time.Duration
}

// projectSequence applies events in arrival order, each followed by the cumulative totals the
// ledger query would return at that point.
func projectSequence(t *testing.T, events []projectorEvent) TransactionState {
	t.Helper()

	var (
		state              TransactionState
		totals             CumulativeTotals
		refunded, disputed int64
		tenantID           = uuid.Must(uuid.NewV7())
		sourceID           = uuid.Must(uuid.NewV7())
	)
	for i, ev := range events {
		entries := []domain.LedgerEntry{{
			TenantID:         tenantID,
			Environment:      db.EnvSandbox,
			SourceID:         sourceID,
			ExternalObjectID: "pi_017",
			EntryType:        ev.entryType,
			Direction:        ev.direction,
			AmountMinor:      ev.amount,
			Currency:         domain.CurrencyUSD,
			Status:           ev.status,
			OccurredAt:       time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC).Add(ev.offset),
			Metadata:         json.RawMessage(ev.metadata),
		}}
		signed := ev.amount
		if ev.direction == domain.DirectionCredit {
			signed = -signed
		}
		if ev.status != domain.StatusSettled && ev.status != domain.StatusReversed {
			signed = 0
		}
		switch ev.entryType {
		case domain.EntryRefund:
			refunded += signed
		case domain.EntrySettlement:
			if ev.direction == domain.DirectionDebit && (ev.status == domain.StatusSettled || ev.status == domain.StatusReversed) {
				totals.ReturnedAmountMinor += ev.amount
			}
		case domain.EntryDispute:
			disputed += signed
			totals.HasLostDispute = totals.HasLostDispute || isLostDispute(entries[0]) ||
				(ev.status == domain.StatusReversed && ev.direction == domain.DirectionDebit)
		case domain.EntryPayout:
			totals.HasPaidPayout = totals.HasPaidPayout || ev.status == domain.StatusSettled
			totals.HasFailedPayout = totals.HasFailedPayout || ev.status == domain.StatusFailed
		}
		if ev.entryType != domain.EntryRefund && ev.entryType != domain.EntryDispute {
			totals.HasSettledPrincipal = totals.HasSettledPrincipal ||
				(ev.status == domain.StatusSettled && !isReturnedPayment(entries[0]))
			totals.HasReversedPrincipal = totals.HasReversedPrincipal || ev.status == domain.StatusReversed
		}
		totals.RefundedAmountMinor, totals.DisputedAmountMinor = max(refunded, 0), max(disputed, 0)

		var err error
		eventID := uuid.Must(uuid.NewV7())
		if i == 0 {
			state, err = InitTransactionState(uuid.Must(uuid.NewV7()), "stripe", eventID, entries)
		} else {
			state, err = ApplyLedgerEntries(state, eventID, entries)
		}
		if err != nil {
			t.Fatalf("events[%d]: project error = %v", i, err)
		}
		if err := applyCumulativeTotals(&state, totals); err != nil {
			t.Fatalf("events[%d]: applyCumulativeTotals() error = %v", i, err)
		}
	}
	return state
}

func TestProjectorArrivalOrderAndDisputeOutcomes(t *testing.T) {
	t.Parallel()

	const lost = `{"dispute_outcome":"lost"}`
	auth := func(amount int64, status domain.TransactionStatus) projectorEvent {
		return projectorEvent{entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amount: amount, status: status}
	}
	capture := func(amount int64) projectorEvent {
		return projectorEvent{entryType: domain.EntryCapture, direction: domain.DirectionCredit, amount: amount, status: domain.StatusCaptured}
	}
	settle := func(amount int64) projectorEvent {
		return projectorEvent{entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amount: amount, status: domain.StatusSettled}
	}
	refund := func(amount int64, status domain.TransactionStatus) projectorEvent {
		return projectorEvent{entryType: domain.EntryRefund, direction: domain.DirectionDebit, amount: amount, status: status}
	}
	dispute := func(amount int64, status domain.TransactionStatus, metadata string) projectorEvent {
		return projectorEvent{entryType: domain.EntryDispute, direction: domain.DirectionDebit, amount: amount, status: status, metadata: metadata}
	}

	withdrawn := dispute(5000, domain.StatusSettled, "")
	lostDispute := dispute(0, domain.StatusSettled, lost)
	reinstated := projectorEvent{entryType: domain.EntryDispute, direction: domain.DirectionCredit, amount: 5000, status: domain.StatusSettled}
	refundFailed := projectorEvent{entryType: domain.EntryRefund, direction: domain.DirectionCredit, amount: 5000, status: domain.StatusSettled}
	payoutPaid := projectorEvent{entryType: domain.EntryPayout, direction: domain.DirectionDebit, amount: 1870, status: domain.StatusSettled}
	payoutFailed := projectorEvent{entryType: domain.EntryPayout, direction: domain.DirectionCredit, amount: 1870, status: domain.StatusFailed}
	at := func(ev projectorEvent, offset time.Duration) projectorEvent {
		ev.offset = offset
		return ev
	}

	for _, tc := range []struct {
		name         string
		events       []projectorEvent
		wantStatus   domain.TransactionStatus
		wantAmount   int64
		wantRefunded int64
		wantDisputed int64
	}{
		{
			name:       "partial refund does not settle an authorization",
			events:     []projectorEvent{auth(5000, domain.StatusAuthorized), refund(1000, domain.StatusSettled)},
			wantStatus: domain.StatusAuthorized, wantAmount: 5000, wantRefunded: 1000,
		},
		{
			name:       "dispute does not settle a pending payment",
			events:     []projectorEvent{auth(5000, domain.StatusPending), dispute(5000, domain.StatusSettled, "")},
			wantStatus: domain.StatusPending, wantAmount: 5000, wantDisputed: 5000,
		},
		{
			name:       "partial refund before partial-capture settlement",
			events:     []projectorEvent{auth(5000, domain.StatusPending), refund(1000, domain.StatusSettled), settle(3000)},
			wantStatus: domain.StatusSettled, wantAmount: 3000, wantRefunded: 1000,
		},
		{
			name:       "partial refund before partial capture",
			events:     []projectorEvent{auth(5000, domain.StatusAuthorized), refund(1000, domain.StatusSettled), capture(3000)},
			wantStatus: domain.StatusCaptured, wantAmount: 3000, wantRefunded: 1000,
		},
		{
			name:       "full refund before partial-capture settlement",
			events:     []projectorEvent{auth(5000, domain.StatusPending), refund(3000, domain.StatusReversed), settle(3000)},
			wantStatus: domain.StatusReversed, wantAmount: 3000, wantRefunded: 3000,
		},
		{
			name:       "full refund first, then stale authorization, then settlement",
			events:     []projectorEvent{refund(3000, domain.StatusReversed), auth(5000, domain.StatusPending), settle(3000)},
			wantStatus: domain.StatusReversed, wantAmount: 3000, wantRefunded: 3000,
		},
		{
			name:       "confirmed principal survives later rows after full refund",
			events:     []projectorEvent{settle(3000), refund(3000, domain.StatusReversed), auth(5000, domain.StatusAuthorized), settle(5000)},
			wantStatus: domain.StatusReversed, wantAmount: 3000, wantRefunded: 3000,
		},
		{
			name:       "stale pending authorization keeps the authorized amount",
			events:     []projectorEvent{auth(4800, domain.StatusAuthorized), auth(5000, domain.StatusPending)},
			wantStatus: domain.StatusAuthorized, wantAmount: 4800,
		},
		{
			name:       "partial dispute loss stays settled",
			events:     []projectorEvent{settle(10000), dispute(2000, domain.StatusSettled, ""), dispute(0, domain.StatusSettled, lost)},
			wantStatus: domain.StatusSettled, wantAmount: 10000, wantDisputed: 2000,
		},
		{
			name:       "partial dispute loss stays settled even when the entry says reversed",
			events:     []projectorEvent{settle(10000), dispute(2000, domain.StatusSettled, ""), dispute(0, domain.StatusReversed, lost)},
			wantStatus: domain.StatusSettled, wantAmount: 10000, wantDisputed: 2000,
		},
		{
			name:       "full dispute loss reverses",
			events:     []projectorEvent{settle(5000), dispute(5000, domain.StatusSettled, ""), dispute(0, domain.StatusSettled, lost)},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantDisputed: 5000,
		},
		{
			name:       "open full dispute does not reverse",
			events:     []projectorEvent{settle(5000), dispute(5000, domain.StatusSettled, "")},
			wantStatus: domain.StatusSettled, wantAmount: 5000, wantDisputed: 5000,
		},
		{
			name: "refund plus lost dispute covers the principal",
			events: []projectorEvent{
				settle(5000), refund(3000, domain.StatusSettled), dispute(2000, domain.StatusSettled, ""), dispute(0, domain.StatusSettled, lost),
			},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantRefunded: 3000, wantDisputed: 2000,
		},
		{
			name:       "lost dispute before its withdrawal",
			events:     []projectorEvent{settle(5000), lostDispute, withdrawn},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantDisputed: 5000,
		},
		{
			name:       "lost dispute before the sale and its withdrawal",
			events:     []projectorEvent{lostDispute, settle(5000), withdrawn},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantDisputed: 5000,
		},
		{
			name:       "withdrawal and lost dispute before the sale",
			events:     []projectorEvent{withdrawn, lostDispute, settle(5000)},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantDisputed: 5000,
		},
		{
			name: "partial lost dispute, then a refund of the remainder",
			events: []projectorEvent{
				settle(5000), dispute(2000, domain.StatusSettled, ""), lostDispute, refund(3000, domain.StatusSettled),
			},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantRefunded: 3000, wantDisputed: 2000,
		},
		{
			name:       "payout paid, then failed",
			events:     []projectorEvent{payoutPaid, payoutFailed},
			wantStatus: domain.StatusReversed, wantAmount: 1870,
		},
		{
			name:       "payout failed, then paid",
			events:     []projectorEvent{payoutFailed, payoutPaid},
			wantStatus: domain.StatusReversed, wantAmount: 1870,
		},
		{
			name:       "payout failed without being paid",
			events:     []projectorEvent{payoutFailed},
			wantStatus: domain.StatusFailed, wantAmount: 1870,
		},
		{
			name: "older failure does not overwrite a newer authorization",
			events: []projectorEvent{
				at(auth(5000, domain.StatusAuthorized), 20*time.Second), at(auth(4000, domain.StatusFailed), 10*time.Second),
			},
			wantStatus: domain.StatusAuthorized, wantAmount: 5000,
		},
		{
			name: "newer failure overwrites an authorization",
			events: []projectorEvent{
				at(auth(5000, domain.StatusAuthorized), 20*time.Second), at(auth(5000, domain.StatusFailed), 25*time.Second),
			},
			wantStatus: domain.StatusFailed, wantAmount: 5000,
		},
		{
			name:       "failed refund settles a reversed payment again",
			events:     []projectorEvent{settle(5000), refund(5000, domain.StatusReversed), refundFailed},
			wantStatus: domain.StatusSettled, wantAmount: 5000,
		},
		{
			name:       "failed refund before the refund it gives back",
			events:     []projectorEvent{settle(5000), refundFailed, refund(5000, domain.StatusReversed)},
			wantStatus: domain.StatusSettled, wantAmount: 5000,
		},
		{
			name:       "reinstated funds settle a lost dispute again",
			events:     []projectorEvent{settle(5000), withdrawn, lostDispute, reinstated},
			wantStatus: domain.StatusSettled, wantAmount: 5000,
		},
		{
			name:       "stale settlement keeps a full refund reversed",
			events:     []projectorEvent{settle(5000), refund(5000, domain.StatusReversed), settle(5000)},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantRefunded: 5000,
		},
		{
			name:       "completing refund before an earlier partial refund",
			events:     []projectorEvent{settle(5000), refund(2000, domain.StatusReversed), refund(3000, domain.StatusSettled)},
			wantStatus: domain.StatusReversed, wantAmount: 5000, wantRefunded: 5000,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := projectSequence(t, tc.events)
			if got.Status != tc.wantStatus || got.AmountMinor != tc.wantAmount ||
				got.RefundedAmountMinor != tc.wantRefunded || got.DisputedAmountMinor != tc.wantDisputed {
				t.Fatalf("got (status=%s, amount=%d, refunded=%d, disputed=%d), want (%s, %d, %d, %d)",
					got.Status, got.AmountMinor, got.RefundedAmountMinor, got.DisputedAmountMinor,
					tc.wantStatus, tc.wantAmount, tc.wantRefunded, tc.wantDisputed)
			}
		})
	}
}

func TestProjectorTreasuryFailureDirection(t *testing.T) {
	t.Parallel()

	transfer := func(direction domain.Direction, status domain.TransactionStatus, object string) projectorEvent {
		return projectorEvent{
			entryType: domain.EntryTransfer, direction: direction, amount: 700, status: status,
			metadata: `{"provider_object":"` + object + `"}`,
		}
	}
	const outbound, inbound = "treasury.outbound_payment", "treasury.inbound_transfer"

	for _, tc := range []struct {
		name          string
		events        []projectorEvent
		wantDirection domain.Direction
	}{
		{
			name: "outbound payment failed before created",
			events: []projectorEvent{
				transfer(domain.DirectionCredit, domain.StatusFailed, outbound),
				transfer(domain.DirectionDebit, domain.StatusPending, outbound),
			},
			wantDirection: domain.DirectionDebit,
		},
		{
			name: "outbound payment created before failed",
			events: []projectorEvent{
				transfer(domain.DirectionDebit, domain.StatusPending, outbound),
				transfer(domain.DirectionCredit, domain.StatusFailed, outbound),
			},
			wantDirection: domain.DirectionDebit,
		},
		{
			name:          "inbound transfer failed",
			events:        []projectorEvent{transfer(domain.DirectionCredit, domain.StatusFailed, inbound)},
			wantDirection: domain.DirectionCredit,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := projectSequence(t, tc.events)
			if got.Direction != tc.wantDirection || got.Status != domain.StatusFailed || got.AmountMinor != 700 {
				t.Fatalf("got (direction=%s, status=%s, amount=%d), want (%s, failed, 700)",
					got.Direction, got.Status, got.AmountMinor, tc.wantDirection)
			}
		})
	}
}

func TestApplyCumulativeTotalsOverflowFailsClosed(t *testing.T) {
	t.Parallel()

	for name, totals := range map[string]CumulativeTotals{
		"disputed plus refunded": {RefundedAmountMinor: math.MaxInt64, DisputedAmountMinor: 1, HasLostDispute: true},
		"refunded plus returned": {RefundedAmountMinor: math.MaxInt64, ReturnedAmountMinor: 1, HasSettledPrincipal: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := TransactionState{AmountMinor: 1, Status: domain.StatusSettled}
			if err := applyCumulativeTotals(&state, totals); !errors.Is(err, domain.ErrAmountOverflow) {
				t.Fatalf("applyCumulativeTotals() error = %v, want ErrAmountOverflow", err)
			}
		})
	}
}

func TestApplyCumulativeTotalsReturnedAmountReversesSettled(t *testing.T) {
	t.Parallel()

	for name, totals := range map[string]CumulativeTotals{
		"full settled return":              {ReturnedAmountMinor: 1000, HasSettledPrincipal: true},
		"partial return plus refund":       {RefundedAmountMinor: 400, ReturnedAmountMinor: 600, HasSettledPrincipal: true},
		"partial return plus lost dispute": {DisputedAmountMinor: 400, ReturnedAmountMinor: 600, HasLostDispute: true, HasSettledPrincipal: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			state := TransactionState{AmountMinor: 1000, Status: domain.StatusSettled}
			if err := applyCumulativeTotals(&state, totals); err != nil {
				t.Fatalf("applyCumulativeTotals() error = %v", err)
			}
			if state.Status != domain.StatusReversed {
				t.Fatalf("Status = %s, want reversed", state.Status)
			}
		})
	}
}

func TestProjectorSameSecondAttemptTieBreakerIsOrderIndependent(t *testing.T) {
	t.Parallel()

	for _, status := range []domain.TransactionStatus{domain.StatusAuthorized, domain.StatusFailed} {
		high := projectorEvent{entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amount: 5000, status: status, offset: 10 * time.Second, metadata: `{"charge_id":"ch_a"}`}
		low := projectorEvent{entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amount: 4500, status: status, offset: 10 * time.Second, metadata: `{"charge_id":"ch_z"}`}
		for name, seq := range map[string][]projectorEvent{
			string(status) + "_high_then_low": {high, low},
			string(status) + "_low_then_high": {low, high},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := projectSequence(t, seq)
				if got.Status != status || got.AmountMinor != 5000 || metadataChargeID(got.Metadata) != "ch_a" {
					t.Fatalf("got (status=%s, amount=%d, charge=%q), want (%s, 5000, ch_a)",
						got.Status, got.AmountMinor, metadataChargeID(got.Metadata), status)
				}
			})
		}

		eqA := projectorEvent{entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amount: 5000, status: status, offset: 10 * time.Second, metadata: `{"charge_id":"ch_a"}`}
		eqB := projectorEvent{entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amount: 5000, status: status, offset: 10 * time.Second, metadata: `{"charge_id":"ch_b"}`}
		for name, seq := range map[string][]projectorEvent{
			string(status) + "_eq_a_then_b": {eqA, eqB},
			string(status) + "_eq_b_then_a": {eqB, eqA},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := projectSequence(t, seq)
				if got.Status != status || got.AmountMinor != 5000 || metadataChargeID(got.Metadata) != "ch_b" {
					t.Fatalf("got (status=%s, amount=%d, charge=%q), want (%s, 5000, ch_b)",
						got.Status, got.AmountMinor, metadataChargeID(got.Metadata), status)
				}
			})
		}
	}
}

func TestCursorEncodeDecodeRoundTrip(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 3, 1, 10, 0, 1, 123456789, time.UTC)
	id := uuid.Must(uuid.NewV7())
	token := EncodeCursor(ts, id)
	got, err := DecodeCursor(token)
	if err != nil {
		t.Fatalf("DecodeCursor() error = %v", err)
	}
	if !got.Time.Equal(ts) || got.ID != id {
		t.Fatalf("DecodeCursor() = %+v, want (%s, %s)", got, ts, id)
	}

	for _, bad := range []string{"", "not-base64!!!", "e30", "eyJ0IjoiMjAyNi0wMy0wMVQxMDowMDowMVoiLCJpZCI6ImJhZCJ9"} {
		if _, decErr := DecodeCursor(bad); decErr == nil {
			t.Fatalf("DecodeCursor(%q) succeeded, want error", bad)
		}
	}

	raw := JSONObject(`{"amount_minor":2450}`)
	encoded, err := json.Marshal(raw)
	if err != nil || string(encoded) != `{"amount_minor":2450}` {
		t.Fatalf("JSONObject marshal = (%s, %v)", string(encoded), err)
	}
}
