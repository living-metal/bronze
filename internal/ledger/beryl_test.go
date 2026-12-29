package ledger

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
)

func TestMapBerylObservationSaleFeeAndRefund(t *testing.T) {
	t.Parallel()

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	rawID := uuid.Must(uuid.NewV7())
	canonID := uuid.Must(uuid.NewV7())
	saleEntryID := uuid.Must(uuid.NewV7())
	feeEntryID := uuid.Must(uuid.NewV7())

	occurred := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	observed := time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC)

	event := CanonicalEventRecord{
		ID:                canonID,
		TenantID:          tenantID,
		Environment:       "sandbox",
		SourceID:          sourceID,
		RawEventID:        rawID,
		RawEventCreatedAt: observed,
		Provider:          "stripe",
		ProviderEventType: "charge.succeeded",
		ExternalEventID:   "evt_017",
		EventType:         string(domain.EventPaymentSucceeded),
		ExternalObjectID:  "pi_017",
		OccurredAt:        occurred,
		Data:              JSONObject(`{"charge_id":"ch_017","payment_intent_id":"pi_017","stripe_account_id":"acct_demo","amount_minor":2450,"currency":"USD"}`),
		Metadata:          JSONObject(`{"provider_object":"charge","charge_id":"ch_017","stripe_account_id":"acct_demo"}`),
	}

	saleEntry := EntryRecord{
		ID:               saleEntryID,
		TenantID:         tenantID,
		Environment:      "sandbox",
		SourceID:         sourceID,
		CanonicalEventID: canonID,
		ExternalObjectID: "pi_017",
		EntryType:        string(domain.EntrySettlement),
		Direction:        string(domain.DirectionCredit),
		AmountMinor:      2450,
		Currency:         "USD",
		Status:           string(domain.StatusSettled),
		OccurredAt:       occurred,
		Metadata:         JSONObject(`{"charge_id":"ch_017","payment_intent_id":"pi_017"}`),
	}

	obs, err := MapBerylObservation(event, saleEntry)
	if err != nil {
		t.Fatalf("MapBerylObservation(sale) error = %v", err)
	}
	if obs.SchemaVersion != BerylSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", obs.SchemaVersion, BerylSchemaVersion)
	}
	if obs.ObservationID != "brz_obs_"+saleEntryID.String() {
		t.Fatalf("ObservationID = %q", obs.ObservationID)
	}
	if obs.Kind != BerylKindSale || obs.Direction != "credit" || obs.AmountMinor != 2450 || obs.Currency != "USD" {
		t.Fatalf("unexpected kind/money: %+v", obs)
	}
	if obs.Source.Channel != BerylChannelWebhook || obs.Source.AccountID != "acct_demo" || obs.Source.RecordID != "ch_017" {
		t.Fatalf("unexpected source: %+v", obs.Source)
	}
	if obs.Source.ProviderEventID == nil || *obs.Source.ProviderEventID != "evt_017" {
		t.Fatalf("ProviderEventID = %v, want evt_017", obs.Source.ProviderEventID)
	}
	if !obs.Source.OccurredAt.Equal(occurred) || !obs.Source.ObservedAt.Equal(observed) {
		t.Fatalf("unexpected timestamps: occurred=%s observed=%s", obs.Source.OccurredAt, obs.Source.ObservedAt)
	}

	hasRef := func(refs []BerylReference, ns, id string) bool {
		for _, r := range refs {
			if r.Namespace == ns && r.ID == id {
				return true
			}
		}
		return false
	}
	for _, wantRef := range []BerylReference{
		{Namespace: "bronze.raw_event", ID: rawID.String()},
		{Namespace: "bronze.canonical_event", ID: canonID.String()},
		{Namespace: "bronze.ledger_entry", ID: saleEntryID.String()},
		{Namespace: "bronze.source", ID: sourceID.String()},
		{Namespace: "provider.sale", ID: "ch_017"},
		{Namespace: "provider.payment_intent", ID: "pi_017"},
	} {
		if !hasRef(obs.References, wantRef.Namespace, wantRef.ID) {
			t.Fatalf("missing reference %+v in %+v", wantRef, obs.References)
		}
	}

	// Fee observation gets distinct observation_id and distinct record_id (never colliding with sale ch_017).
	feeEntry := EntryRecord{
		ID:               feeEntryID,
		TenantID:         tenantID,
		Environment:      "sandbox",
		SourceID:         sourceID,
		CanonicalEventID: canonID,
		ExternalObjectID: "pi_017",
		EntryType:        string(domain.EntryFee),
		Direction:        string(domain.DirectionDebit),
		AmountMinor:      75,
		Currency:         "USD",
		Status:           string(domain.StatusSettled),
		OccurredAt:       occurred,
		Metadata:         JSONObject(`{"charge_id":"ch_017","fee_kind":"stripe_fee"}`),
	}
	feeObs, err := MapBerylObservation(event, feeEntry)
	if err != nil {
		t.Fatalf("MapBerylObservation(fee) error = %v", err)
	}
	if feeObs.Kind != BerylKindFee || feeObs.Direction != "debit" || feeObs.AmountMinor != 75 || feeObs.Source.RecordID != "ch_017:fee:stripe_fee" {
		t.Fatalf("unexpected fee observation: %+v", feeObs)
	}

	// Verify JSON serialization round-trips with exact safe integers and non-null provider_event_id.
	encoded, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("Marshal(obs) error = %v", err)
	}
	var decoded BerylObservation
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("Unmarshal(obs) error = %v", err)
	}
	if decoded.AmountMinor != 2450 || decoded.Source.ProviderEventID == nil || *decoded.Source.ProviderEventID != "evt_017" {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}

	// Safe-integer upper boundary check (2^53 - 1 passes, 2^53 fails).
	boundaryEntry := saleEntry
	boundaryEntry.AmountMinor = BerylMaxSafeInteger
	if _, err := MapBerylObservation(event, boundaryEntry); err != nil {
		t.Fatalf("BerylMaxSafeInteger boundary rejected: %v", err)
	}
	overflowEntry := saleEntry
	overflowEntry.AmountMinor = BerylMaxSafeInteger + 1
	if _, err := MapBerylObservation(event, overflowEntry); !errors.Is(err, ErrInvalidBerylObservation) {
		t.Fatalf("BerylMaxSafeInteger+1 err = %v, want ErrInvalidBerylObservation", err)
	}

	// Scope mismatch fails closed.
	wrongTenantEntry := saleEntry
	wrongTenantEntry.TenantID = uuid.Must(uuid.NewV7())
	if _, err := MapBerylObservation(event, wrongTenantEntry); !errors.Is(err, ErrInvalidBerylObservation) {
		t.Fatalf("cross-tenant MapBerylObservation err = %v, want ErrInvalidBerylObservation", err)
	}
}

func TestBerylExportsOnlySettledMovements(t *testing.T) {
	t.Parallel()

	event := CanonicalEventRecord{
		ID:                uuid.Must(uuid.NewV7()),
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       "sandbox",
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: time.Date(2026, 3, 1, 10, 0, 1, 0, time.UTC),
		Provider:          "stripe",
		ExternalEventID:   "evt_017",
	}

	for _, tc := range []struct {
		name      string
		entryType domain.EntryType
		direction domain.Direction
		status    domain.TransactionStatus
		amount    int64
		wantKind  string // empty means the entry must be rejected
	}{
		{"settled sale", domain.EntrySettlement, domain.DirectionCredit, domain.StatusSettled, 2450, BerylKindSale},
		{"returned payment", domain.EntrySettlement, domain.DirectionDebit, domain.StatusReversed, 2450, BerylKindSale},
		{"returned payment sent as settled", domain.EntrySettlement, domain.DirectionDebit, domain.StatusSettled, 2450, BerylKindSale},
		{"partial refund", domain.EntryRefund, domain.DirectionDebit, domain.StatusSettled, 500, BerylKindRefund},
		{"full refund", domain.EntryRefund, domain.DirectionDebit, domain.StatusReversed, 500, BerylKindRefund},
		{"fee", domain.EntryFee, domain.DirectionDebit, domain.StatusSettled, 75, BerylKindFee},
		{"paid payout", domain.EntryPayout, domain.DirectionDebit, domain.StatusSettled, 1870, BerylKindDeposit},
		{"transfer", domain.EntryTransfer, domain.DirectionDebit, domain.StatusSettled, 100, BerylKindTransfer},
		{"transfer reversal", domain.EntryTransfer, domain.DirectionCredit, domain.StatusReversed, 100, BerylKindTransfer},
		{"dispute withdrawal", domain.EntryDispute, domain.DirectionDebit, domain.StatusSettled, 2450, BerylKindDispute},
		{"failed refund credit", domain.EntryRefund, domain.DirectionCredit, domain.StatusSettled, 500, BerylKindRefund},
		{"dispute reinstatement", domain.EntryDispute, domain.DirectionCredit, domain.StatusSettled, 2450, BerylKindDispute},

		{"failed payment", domain.EntryAuthorization, domain.DirectionCredit, domain.StatusFailed, 2450, ""},
		{"pending payment", domain.EntryAuthorization, domain.DirectionCredit, domain.StatusPending, 2450, ""},
		{"authorized payment", domain.EntryAuthorization, domain.DirectionCredit, domain.StatusAuthorized, 2450, ""},
		{"captured payment", domain.EntryCapture, domain.DirectionCredit, domain.StatusCaptured, 2450, ""},
		{"settled authorization", domain.EntryAuthorization, domain.DirectionCredit, domain.StatusSettled, 2450, ""},
		{"canceled settlement", domain.EntrySettlement, domain.DirectionCredit, domain.StatusCanceled, 2450, ""},
		{"reversed settlement credit", domain.EntrySettlement, domain.DirectionCredit, domain.StatusReversed, 2450, ""},
		{"zero settlement", domain.EntrySettlement, domain.DirectionCredit, domain.StatusSettled, 0, ""},
		{"zero lost dispute", domain.EntryDispute, domain.DirectionDebit, domain.StatusReversed, 0, ""},
		{"pending payout", domain.EntryPayout, domain.DirectionDebit, domain.StatusPending, 1870, ""},
		{"failed payout credit", domain.EntryPayout, domain.DirectionCredit, domain.StatusFailed, 1870, ""},
	} {
		obs, err := MapBerylObservation(event, EntryRecord{
			ID:               uuid.Must(uuid.NewV7()),
			TenantID:         event.TenantID,
			Environment:      event.Environment,
			SourceID:         event.SourceID,
			CanonicalEventID: event.ID,
			ExternalObjectID: "pi_017",
			EntryType:        string(tc.entryType),
			Direction:        string(tc.direction),
			AmountMinor:      tc.amount,
			Currency:         "USD",
			Status:           string(tc.status),
		})
		if tc.wantKind == "" {
			if !errors.Is(err, ErrInvalidBerylObservation) {
				t.Errorf("%s: err = %v, want ErrInvalidBerylObservation", tc.name, err)
			}
			continue
		}
		if err != nil || obs.Kind != tc.wantKind || obs.Direction != string(tc.direction) {
			t.Errorf("%s: MapBerylObservation() = (kind=%q, direction=%q, %v), want (%q, %q)", tc.name, obs.Kind, obs.Direction, err, tc.wantKind, tc.direction)
		}
	}
}

func TestBerylRecordIDsAreUniquePerMovement(t *testing.T) {
	t.Parallel()

	const credit, debit = domain.DirectionCredit, domain.DirectionDebit
	for _, tc := range []struct {
		name      string
		entryType domain.EntryType
		direction domain.Direction
		status    domain.TransactionStatus
		metadata  string
		want      string
	}{
		{"sale", domain.EntrySettlement, credit, domain.StatusSettled, `{"charge_id":"ch_1"}`, "ch_1"},
		{"returned payment", domain.EntrySettlement, debit, domain.StatusReversed, `{"charge_id":"ch_1"}`, "ch_1:reversal:evt_1"},
		{"returned payment without charge_id", domain.EntrySettlement, debit, domain.StatusReversed, `{}`, "obj_1:reversal:evt_1"},
		{"fee", domain.EntryFee, debit, domain.StatusSettled, `{"charge_id":"ch_1","fee_kind":"stripe_fee"}`, "ch_1:fee:stripe_fee"},
		{"fee without fee_kind", domain.EntryFee, debit, domain.StatusSettled, `{}`, "obj_1:fee:evt_1"},
		{"refund", domain.EntryRefund, debit, domain.StatusSettled, `{"refund_id":"re_1","charge_id":"ch_1"}`, "re_1"},
		{"failed refund", domain.EntryRefund, credit, domain.StatusSettled, `{"refund_id":"re_1","charge_id":"ch_1"}`, "re_1:reversal"},
		{"refund without refund_id", domain.EntryRefund, debit, domain.StatusSettled, `{"charge_id":"ch_1"}`, "ch_1:refund:evt_1"},
		{"refund without any ID", domain.EntryRefund, debit, domain.StatusSettled, `{}`, "obj_1:refund:evt_1"},
		{"dispute", domain.EntryDispute, debit, domain.StatusSettled, `{"dispute_id":"dp_1"}`, "dp_1"},
		{"reinstated dispute", domain.EntryDispute, credit, domain.StatusSettled, `{"dispute_id":"dp_1"}`, "dp_1:reinstated"},
		{"dispute without dispute_id", domain.EntryDispute, debit, domain.StatusSettled, `{"charge_id":"ch_1"}`, "ch_1:dispute:evt_1"},
		{"payout", domain.EntryPayout, debit, domain.StatusSettled, `{"payout_id":"po_1"}`, "po_1"},
		{"failed paid payout", domain.EntryPayout, credit, domain.StatusFailed, `{"payout_id":"po_1"}`, "po_1:reversal"},
		{"transfer", domain.EntryTransfer, debit, domain.StatusSettled, `{"transfer_id":"tr_1"}`, "tr_1"},
		{"transfer reversal", domain.EntryTransfer, credit, domain.StatusSettled, `{"transfer_id":"tr_1","reversal_id":"trr_1","reversed_total_minor":100}`, "trr_1"},
		{"transfer reversal without reversal_id", domain.EntryTransfer, credit, domain.StatusSettled, `{"transfer_id":"tr_1","reversed_total_minor":100}`, "tr_1:reversal:evt_1"},
		{"returned outbound payment", domain.EntryTransfer, credit, domain.StatusReversed, `{"provider_object":"treasury.outbound_payment"}`, "obj_1:reversal:evt_1"},
		{"received credit", domain.EntryTransfer, credit, domain.StatusSettled, `{"provider_object":"treasury.received_credit"}`, "obj_1"},
	} {
		event := CanonicalEventRecord{ID: uuid.Must(uuid.NewV7()), ExternalEventID: "evt_1"}
		obs, err := mapBerylObservation(event, EntryRecord{
			CanonicalEventID: event.ID,
			ExternalObjectID: "obj_1",
			EntryType:        string(tc.entryType),
			Direction:        string(tc.direction),
			AmountMinor:      100,
			Currency:         "USD",
			Status:           string(tc.status),
			Metadata:         JSONObject(tc.metadata),
		}, true)
		if err != nil || obs.Source.RecordID != tc.want {
			t.Errorf("%s: record_id = (%q, %v), want %q", tc.name, obs.Source.RecordID, err, tc.want)
		}
	}
}

func TestBuildListObservationsQueryFiltersExportableRows(t *testing.T) {
	t.Parallel()

	const settled = "l.status IN ('settled', 'reversed') AND l.amount_minor > 0 AND ("
	conditions := map[string]string{
		BerylKindSale: "(l.entry_type = 'settlement' AND l.direction = 'credit' AND l.status = 'settled')" +
			" OR (l.entry_type = 'settlement' AND l.direction = 'debit')",
		BerylKindRefund:   "(l.entry_type = 'refund')",
		BerylKindFee:      "(l.entry_type = 'fee' AND l.direction = 'debit')",
		BerylKindDeposit:  "(l.entry_type = 'payout')",
		BerylKindTransfer: "(l.entry_type = 'transfer')",
		BerylKindDispute:  "(l.entry_type = 'dispute')",
	}
	tenantCtx := db.TenantContext{TenantID: uuid.Must(uuid.NewV7()), Environment: db.EnvSandbox}

	query, _, err := buildListObservationsQuery(tenantCtx, ObservationFilter{}, 51)
	if err != nil {
		t.Fatalf("buildListObservationsQuery() error = %v", err)
	}
	if !strings.Contains(query, " AND (("+settled) || !strings.Contains(query, ") OR "+failedPaidPayoutSQL+")") {
		t.Fatalf("query lacks the settled-movement or paid-then-failed payout filter:\n%s", query)
	}
	for kind, cond := range conditions {
		if !strings.Contains(query, cond) {
			t.Errorf("unfiltered query lacks %s condition %s", kind, cond)
		}
		kindQuery, _, kindErr := buildListObservationsQuery(tenantCtx, ObservationFilter{Kind: &kind}, 51)
		if kindErr != nil {
			t.Fatalf("buildListObservationsQuery(%s) error = %v", kind, kindErr)
		}
		want := " AND " + settled + cond + ")"
		if kind == BerylKindDeposit {
			want = " AND l.entry_type = 'payout' AND l.status IN ('settled', 'reversed', 'failed') AND l.amount_minor > 0" +
				" AND ((" + settled + cond + ")) OR " + failedPaidPayoutSQL + ")"
		}
		if !strings.Contains(kindQuery, want) {
			t.Errorf("%s query is not narrowed to %s:\n%s", kind, cond, kindQuery)
		}
	}
	for _, lifecycle := range []string{"'authorization'", "'capture'"} {
		if strings.Contains(query, lifecycle) {
			t.Errorf("query admits lifecycle entry_type %s", lifecycle)
		}
	}

	unknown := "authorization"
	if _, _, unknownErr := buildListObservationsQuery(tenantCtx, ObservationFilter{Kind: &unknown}, 51); !errors.Is(unknownErr, ErrInvalidBerylObservation) {
		t.Fatalf("unknown kind err = %v, want ErrInvalidBerylObservation", unknownErr)
	}
}
