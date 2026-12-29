package stripe_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/stripe"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ingest"
)

type expectedEntry struct {
	extObjID    string
	entryType   domain.EntryType
	direction   domain.Direction
	amountMinor int64
	currency    domain.Currency
	status      domain.TransactionStatus
	movementKey string
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return raw
}

func newTestRegistry(t *testing.T) *adapter.Registry {
	t.Helper()
	reg := adapter.NewRegistry()
	if err := reg.Register(stripe.New()); err != nil {
		t.Fatalf("Register(stripe) error = %v", err)
	}
	return reg
}

func normalizeRaw(t *testing.T, reg *adapter.Registry, raw []byte) adapter.NormalizationResult {
	t.Helper()
	return normalizeIn(t, reg, db.EnvSandbox, raw)
}

func normalizeIn(t *testing.T, reg *adapter.Registry, env db.Environment, raw []byte) adapter.NormalizationResult {
	t.Helper()
	stripeAdapter := stripe.New()
	eventID, err := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: raw})
	if err != nil {
		t.Fatalf("ExtractEventID() error = %v", err)
	}
	classified, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
	if err != nil {
		t.Fatalf("ClassifyEvent() error = %v", err)
	}
	res, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderStripe, adapter.NormalizeInput{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       env,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: time.Now().UTC(),
		ExternalEventID:   eventID,
		ProviderEventType: classified.ProviderEventType,
		RawBody:           raw,
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidate() error = %v", err)
	}
	return res
}

func normalizeFixture(t *testing.T, reg *adapter.Registry, name string) adapter.NormalizationResult {
	t.Helper()
	return normalizeRaw(t, reg, loadFixture(t, name))
}

func TestGoldenFixturesAll40(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	stripeAdapter := stripe.New()

	cases := []struct {
		fixture         string
		wantEventID     string
		wantEventType   domain.EventType
		wantFinancial   bool
		wantExtObjID    string
		wantEntries     []expectedEntry
		wantDataContain []string
		wantMetaContain []string
	}{
		{
			fixture:       "01_payment_intent_created.json",
			wantEventID:   "evt_syn_pi_created_01",
			wantEventType: domain.EventPaymentProcessing,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusPending},
			},
		},
		{
			fixture:       "02_payment_intent_requires_action.json",
			wantEventID:   "evt_syn_pi_action_02",
			wantEventType: domain.EventPaymentRequiresAction,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusPending},
			},
		},
		{
			fixture:       "03_payment_intent_amount_capturable_updated.json",
			wantEventID:   "evt_syn_pi_auth_03",
			wantEventType: domain.EventPaymentAuthorized,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 4800, currency: domain.CurrencyUSD, status: domain.StatusAuthorized},
			},
		},
		{
			fixture:       "04_payment_intent_succeeded.json",
			wantEventID:   "evt_syn_pi_succeeded_04",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "settlement:pi_syn_001"},
			},
			wantDataContain: []string{`"charge_id":"ch_syn_001"`},
		},
		{
			fixture:       "05_payment_intent_succeeded_jpy_zero_decimal.json",
			wantEventID:   "evt_syn_pi_jpy_05",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_jpy_005",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_jpy_005", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 1500, currency: domain.CurrencyJPY, status: domain.StatusSettled, movementKey: "settlement:pi_syn_jpy_005"},
			},
		},
		{
			fixture:       "06_payment_intent_succeeded_mga_wire_zero_decimal.json",
			wantEventID:   "evt_syn_pi_mga_06",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_mga_006",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_mga_006", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 2500000, currency: domain.Currency("MGA"), status: domain.StatusSettled, movementKey: "settlement:pi_syn_mga_006"},
			},
		},
		{
			fixture:       "07_payment_intent_succeeded_connect_app_fee.json",
			wantEventID:   "evt_syn_pi_connect_fee_07",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_connect_007",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_connect_007", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 10000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "settlement:pi_syn_connect_007"},
				{extObjID: "pi_syn_connect_007", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 250, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "fee:application_fee:pi_syn_connect_007"},
			},
			wantDataContain: []string{`"stripe_account_id":"acct_syn_connect_01"`, `"application_fee_minor":250`},
			wantMetaContain: []string{`"stripe_account_id":"acct_syn_connect_01"`},
		},
		{
			fixture:       "08_payment_intent_payment_failed.json",
			wantEventID:   "evt_syn_pi_failed_08",
			wantEventType: domain.EventPaymentFailed,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "09_payment_intent_canceled.json",
			wantEventID:   "evt_syn_pi_canceled_09",
			wantEventType: domain.EventPaymentCanceled,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_cancel_009",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_cancel_009", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 3200, currency: domain.Currency("CAD"), status: domain.StatusCanceled},
			},
		},
		{
			fixture:       "10_charge_captured.json",
			wantEventID:   "evt_syn_ch_captured_10",
			wantEventType: domain.EventPaymentCaptured,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "settlement:pi_syn_001"},
			},
		},
		{
			fixture:       "11_charge_succeeded_with_balance_tx_fee.json",
			wantEventID:   "evt_syn_ch_succeeded_fee_11",
			wantEventType: domain.EventPaymentSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_fee_011",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_fee_011", entryType: domain.EntrySettlement, direction: domain.DirectionCredit, amountMinor: 10000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "settlement:pi_syn_fee_011"},
				{extObjID: "pi_syn_fee_011", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 320, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "fee:stripe_fee:pi_syn_fee_011"},
				{extObjID: "pi_syn_fee_011", entryType: domain.EntryFee, direction: domain.DirectionDebit, amountMinor: 150, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "fee:application_fee:pi_syn_fee_011"},
			},
			wantDataContain: []string{`"processing_fee_minor":320`, `"application_fee_minor":150`},
		},
		{
			fixture:       "12_charge_failed.json",
			wantEventID:   "evt_syn_ch_failed_12",
			wantEventType: domain.EventPaymentFailed,
			wantFinancial: true,
			wantExtObjID:  "ch_syn_fail_012",
			wantEntries: []expectedEntry{
				{extObjID: "ch_syn_fail_012", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 4500, currency: domain.CurrencyEUR, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "13_charge_refunded_partial_first.json",
			wantEventID:   "evt_syn_ch_refund_13",
			wantEventType: domain.EventRefundSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionDebit, amountMinor: 1000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "refund:debit:re_syn_001"},
			},
			wantDataContain: []string{`"partial_refund":true`, `"refund_id":"re_syn_001"`},
		},
		{
			fixture:       "14_charge_refunded_partial_second.json",
			wantEventID:   "evt_syn_ch_refund_14",
			wantEventType: domain.EventRefundSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionDebit, amountMinor: 1500, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "refund:debit:re_syn_002"},
			},
			wantDataContain: []string{`"partial_refund":true`, `"refund_total_minor":2500`},
		},
		{
			fixture:       "15_charge_refunded_full.json",
			wantEventID:   "evt_syn_ch_refund_full_15",
			wantEventType: domain.EventRefundSucceeded,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionDebit, amountMinor: 2500, currency: domain.CurrencyUSD, status: domain.StatusReversed, movementKey: "refund:debit:re_syn_003"},
			},
			wantDataContain: []string{`"partial_refund":false`, `"refund_total_minor":5000`},
		},
		{
			fixture:       "16_charge_dispute_created.json",
			wantEventID:   "evt_syn_dp_created_16",
			wantEventType: domain.EventDisputeCreated,
			wantFinancial: false,
			wantExtObjID:  "pi_syn_001",
			wantEntries:   nil,
		},
		{
			fixture:       "17_charge_dispute_closed_won.json",
			wantEventID:   "evt_syn_dp_won_17",
			wantEventType: domain.EventDisputeWon,
			wantFinancial: false,
			wantExtObjID:  "pi_syn_001",
			wantEntries:   nil,
		},
		{
			fixture:       "18_charge_dispute_closed_lost.json",
			wantEventID:   "evt_syn_dp_lost_18",
			wantEventType: domain.EventDisputeLost,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionDebit, amountMinor: 0, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "dispute:lost:dp_syn_018"},
			},
			wantMetaContain: []string{`"dispute_outcome":"lost"`, `"dispute_amount_minor":5000`},
		},
		{
			fixture:       "19_transfer_created.json",
			wantEventID:   "evt_syn_tr_created_19",
			wantEventType: domain.EventTransferCreated,
			wantFinancial: true,
			wantExtObjID:  "tr_syn_019",
			wantEntries: []expectedEntry{
				{extObjID: "tr_syn_019", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 8500, currency: domain.CurrencyUSD, status: domain.StatusSettled},
			},
			wantDataContain: []string{`"destination_account_id":"acct_syn_dest_01"`},
		},
		{
			fixture:       "20_transfer_reversed_partial.json",
			wantEventID:   "evt_syn_tr_rev_20",
			wantEventType: domain.EventTransferReversed,
			wantFinancial: true,
			wantExtObjID:  "tr_syn_019",
			wantEntries: []expectedEntry{
				{extObjID: "tr_syn_019", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 2000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "transfer:reversal:trr_syn_020"},
			},
			wantDataContain: []string{`"reversal_id":"trr_syn_020"`, `"reversed_total_minor":3500`, `"partial_reversal":true`},
			wantMetaContain: []string{`"reversal_id":"trr_syn_020"`, `"reversed_total_minor":3500`, `"partial_reversal":true`},
		},
		{
			fixture:       "21_payout_created.json",
			wantEventID:   "evt_syn_po_created_21",
			wantEventType: domain.EventPayoutCreated,
			wantFinancial: true,
			wantExtObjID:  "po_syn_021",
			wantEntries: []expectedEntry{
				{extObjID: "po_syn_021", entryType: domain.EntryPayout, direction: domain.DirectionDebit, amountMinor: 120000, currency: domain.CurrencyGBP, status: domain.StatusPending},
			},
		},
		{
			fixture:       "22_payout_paid.json",
			wantEventID:   "evt_syn_po_paid_22",
			wantEventType: domain.EventPayoutPaid,
			wantFinancial: true,
			wantExtObjID:  "po_syn_021",
			wantEntries: []expectedEntry{
				{extObjID: "po_syn_021", entryType: domain.EntryPayout, direction: domain.DirectionDebit, amountMinor: 120000, currency: domain.CurrencyGBP, status: domain.StatusSettled},
			},
		},
		{
			fixture:       "23_payout_failed.json",
			wantEventID:   "evt_syn_po_failed_23",
			wantEventType: domain.EventPayoutFailed,
			wantFinancial: true,
			wantExtObjID:  "po_syn_023",
			wantEntries: []expectedEntry{
				{extObjID: "po_syn_023", entryType: domain.EntryPayout, direction: domain.DirectionCredit, amountMinor: 45000, currency: domain.CurrencyGBP, status: domain.StatusFailed},
			},
		},
		{
			fixture:         "24_account_updated.json",
			wantEventID:     "evt_syn_acct_updated_24",
			wantEventType:   domain.EventAccountUpdated,
			wantFinancial:   false,
			wantExtObjID:    "acct_syn_connect_01",
			wantEntries:     nil,
			wantDataContain: []string{`"charges_enabled":true`, `"payouts_enabled":true`, `"default_currency":"USD"`},
		},
		{
			fixture:       "25_treasury_received_credit_succeeded.json",
			wantEventID:   "evt_syn_rc_succeeded_25",
			wantEventType: domain.EventTreasuryCreditReceived,
			wantFinancial: true,
			wantExtObjID:  "rc_syn_025",
			wantEntries: []expectedEntry{
				{extObjID: "rc_syn_025", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 250000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "treasury:settled:rc_syn_025"},
			},
			wantDataContain: []string{`"financial_account_id":"fa_syn_001"`},
		},
		{
			fixture:       "26_treasury_received_debit_created.json",
			wantEventID:   "evt_syn_rd_created_26",
			wantEventType: domain.EventTreasuryDebitReceived,
			wantFinancial: true,
			wantExtObjID:  "rd_syn_026",
			wantEntries: []expectedEntry{
				{extObjID: "rd_syn_026", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 75000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "treasury:settled:rd_syn_026"},
			},
		},
		{
			fixture:       "27_treasury_outbound_payment_created.json",
			wantEventID:   "evt_syn_obp_created_27",
			wantEventType: domain.EventTreasuryOutboundPaymentCreated,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_027",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_027", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 180000, currency: domain.CurrencyUSD, status: domain.StatusPending},
			},
		},
		{
			fixture:       "28_treasury_outbound_payment_posted.json",
			wantEventID:   "evt_syn_obp_posted_28",
			wantEventType: domain.EventTreasuryOutboundPaymentPosted,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_027",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_027", entryType: domain.EntryTransfer, direction: domain.DirectionDebit, amountMinor: 180000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "treasury:settled:obp_syn_027"},
			},
		},
		{
			fixture:       "29_treasury_outbound_payment_returned.json",
			wantEventID:   "evt_syn_obp_returned_29",
			wantEventType: domain.EventTreasuryOutboundPaymentReturn,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_027",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_027", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 180000, currency: domain.CurrencyUSD, status: domain.StatusReversed},
			},
		},
		{
			fixture:       "30_treasury_inbound_transfer_succeeded.json",
			wantEventID:   "evt_syn_ibt_succeeded_30",
			wantEventType: domain.EventTreasuryInboundTransferSuccess,
			wantFinancial: true,
			wantExtObjID:  "ibt_syn_030",
			wantEntries: []expectedEntry{
				{extObjID: "ibt_syn_030", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 500000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "treasury:settled:ibt_syn_030"},
			},
		},
		{
			fixture:       "31_treasury_inbound_transfer_failed.json",
			wantEventID:   "evt_syn_ibt_failed_31",
			wantEventType: domain.EventTreasuryInboundTransferFailed,
			wantFinancial: true,
			wantExtObjID:  "ibt_syn_031",
			wantEntries: []expectedEntry{
				{extObjID: "ibt_syn_031", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 90000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "32_unclassified_customer_updated.json",
			wantEventID:   "evt_syn_cust_updated_32",
			wantEventType: domain.EventUnclassified,
			wantFinancial: false,
			wantExtObjID:  "cus_syn_032",
			wantEntries:   nil,
		},
		{
			fixture:       "33_charge_succeeded_uncaptured_manual_auth.json",
			wantEventID:   "evt_syn_ch_manual_auth_33",
			wantEventType: domain.EventPaymentAuthorized,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_auth_033",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_auth_033", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 7500, currency: domain.CurrencyUSD, status: domain.StatusAuthorized},
			},
			wantDataContain: []string{`"captured":false`},
		},
		{
			fixture:       "34_charge_expired.json",
			wantEventID:   "evt_syn_ch_expired_34",
			wantEventType: domain.EventPaymentCanceled,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_auth_033",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_auth_033", entryType: domain.EntryAuthorization, direction: domain.DirectionCredit, amountMinor: 7500, currency: domain.CurrencyUSD, status: domain.StatusCanceled},
			},
		},
		{
			fixture:       "35_refund_failed_async.json",
			wantEventID:   "evt_syn_rf_failed_35",
			wantEventType: domain.EventRefundFailed,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryRefund, direction: domain.DirectionCredit, amountMinor: 1500, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "refund:credit:re_syn_fail_035"},
			},
			wantDataContain: []string{`"failure_reason":"expired_or_canceled_card"`, `"direction":"credit"`},
		},
		{
			fixture:         "36_charge_dispute_warning_inquiry.json",
			wantEventID:     "evt_syn_dp_inquiry_36",
			wantEventType:   domain.EventDisputeCreated,
			wantFinancial:   false,
			wantExtObjID:    "pi_syn_001",
			wantEntries:     nil,
			wantDataContain: []string{`"inquiry":true`},
		},
		{
			fixture:       "37_treasury_received_credit_failed.json",
			wantEventID:   "evt_syn_rc_failed_37",
			wantEventType: domain.EventTreasuryCreditFailed,
			wantFinancial: true,
			wantExtObjID:  "rc_syn_037",
			wantEntries: []expectedEntry{
				{extObjID: "rc_syn_037", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 40000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "38_treasury_outbound_payment_failed.json",
			wantEventID:   "evt_syn_obp_failed_38",
			wantEventType: domain.EventTreasuryOutboundPaymentFailed,
			wantFinancial: true,
			wantExtObjID:  "obp_syn_038",
			wantEntries: []expectedEntry{
				{extObjID: "obp_syn_038", entryType: domain.EntryTransfer, direction: domain.DirectionCredit, amountMinor: 60000, currency: domain.CurrencyUSD, status: domain.StatusFailed},
			},
		},
		{
			fixture:       "39_charge_dispute_funds_withdrawn.json",
			wantEventID:   "evt_syn_dp_withdrawn_39",
			wantEventType: domain.EventDisputeUpdated,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionDebit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "dispute:debit:dp_syn_016"},
			},
		},
		{
			fixture:       "40_charge_dispute_funds_reinstated.json",
			wantEventID:   "evt_syn_dp_reinstated_40",
			wantEventType: domain.EventDisputeWon,
			wantFinancial: true,
			wantExtObjID:  "pi_syn_001",
			wantEntries: []expectedEntry{
				{extObjID: "pi_syn_001", entryType: domain.EntryDispute, direction: domain.DirectionCredit, amountMinor: 5000, currency: domain.CurrencyUSD, status: domain.StatusSettled, movementKey: "dispute:credit:dp_syn_016"},
			},
		},
	}

	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatalf("ReadDir(testdata) error = %v", err)
	}
	if len(entries) != len(cases) {
		t.Fatalf("testdata fixture count = %d, test cases = %d (every golden fixture must be tested)", len(entries), len(cases))
	}

	piiTokens := []string{
		"synthetic_buyer@example.invalid",
		"synthetic_charge_pii@example.invalid",
		"synthetic_owner_pii@example.invalid",
		"synthetic_customer_pii@example.invalid",
		"+15550100199",
		"Synthetic Merchant LLC",
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			t.Parallel()
			raw := loadFixture(t, tc.fixture)

			gotID, idErr := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: raw})
			if idErr != nil {
				t.Fatalf("ExtractEventID() error = %v", idErr)
			}
			if gotID != tc.wantEventID {
				t.Fatalf("ExtractEventID() = %q, want %q", gotID, tc.wantEventID)
			}

			classified, classErr := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
			if classErr != nil {
				t.Fatalf("ClassifyEvent() error = %v", classErr)
			}
			if classified.CanonicalType != tc.wantEventType || classified.Financial != tc.wantFinancial {
				t.Fatalf("ClassifyEvent() = %+v, want (%s, financial=%v)", classified, tc.wantEventType, tc.wantFinancial)
			}

			res := normalizeFixture(t, reg, tc.fixture)
			if res.Event.EventType != tc.wantEventType {
				t.Fatalf("Event.EventType = %q, want %q", res.Event.EventType, tc.wantEventType)
			}
			if res.Event.ExternalObjectID != tc.wantExtObjID {
				t.Fatalf("Event.ExternalObjectID = %q, want %q", res.Event.ExternalObjectID, tc.wantExtObjID)
			}

			if len(res.LedgerEntries) != len(tc.wantEntries) {
				t.Fatalf("len(LedgerEntries) = %d, want %d", len(res.LedgerEntries), len(tc.wantEntries))
			}
			for i, want := range tc.wantEntries {
				got := res.LedgerEntries[i]
				if got.ExternalObjectID != want.extObjID ||
					got.EntryType != want.entryType ||
					got.Direction != want.direction ||
					got.AmountMinor != want.amountMinor ||
					got.Currency != want.currency ||
					got.Status != want.status ||
					got.MovementKey != want.movementKey {
					t.Fatalf("LedgerEntries[%d] = %+v, want %+v", i, got, want)
				}
			}

			dataStr := string(res.Event.Data)
			metaStr := string(res.Event.Metadata)
			for _, sub := range tc.wantDataContain {
				if !strings.Contains(dataStr, sub) {
					t.Fatalf("Event.Data missing %q: %s", sub, dataStr)
				}
			}
			for _, sub := range tc.wantMetaContain {
				if !strings.Contains(metaStr, sub) {
					t.Fatalf("Event.Metadata missing %q: %s", sub, metaStr)
				}
			}

			if strings.Contains(dataStr+metaStr, "stripe_wire_") {
				t.Fatalf("canonical event carries wire hints (data=%s, meta=%s)", dataStr, metaStr)
			}

			for _, pii := range piiTokens {
				if strings.Contains(dataStr, pii) || strings.Contains(metaStr, pii) {
					t.Fatalf("canonical event leaked PII %q (data=%s, meta=%s)", pii, dataStr, metaStr)
				}
			}
		})
	}
}

func TestOutOfOrderAndMultiStepFinancialSequences(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)

	var projected domain.TransactionStatus
	for _, fixture := range []string{
		"04_payment_intent_succeeded.json",
		"01_payment_intent_created.json",
		"03_payment_intent_amount_capturable_updated.json",
		"10_charge_captured.json",
		"08_payment_intent_payment_failed.json",
	} {
		res := normalizeFixture(t, reg, fixture)
		next := res.LedgerEntries[0].Status
		if domain.CanTransition(projected, next) {
			projected = next
		}
	}
	if projected != domain.StatusSettled {
		t.Fatalf("out-of-order Payments projected status = %q, want settled", projected)
	}

	status := domain.StatusSettled
	var cumulativeRefund int64
	for _, fixture := range []string{
		"13_charge_refunded_partial_first.json",
		"14_charge_refunded_partial_second.json",
		"15_charge_refunded_full.json",
	} {
		res := normalizeFixture(t, reg, fixture)
		entry := res.LedgerEntries[0]
		var err error
		cumulativeRefund, err = domain.CheckedAddInt64(cumulativeRefund, entry.AmountMinor)
		if err != nil {
			t.Fatalf("CheckedAddInt64() error = %v", err)
		}
		if domain.CanTransition(status, entry.Status) {
			status = entry.Status
		}
	}
	if cumulativeRefund != 5000 || status != domain.StatusReversed {
		t.Fatalf("cumulative partial refund = (%d, %q), want (5000, reversed)", cumulativeRefund, status)
	}
}

func TestStripeEdgeCasesSignatureAndMalformedPayloads(t *testing.T) {
	t.Parallel()

	reg := newTestRegistry(t)
	stripeAdapter := stripe.New()
	now := time.Unix(1735689600, 0).UTC()
	primary := []byte("synthetic_primary_stripe_key")
	secondary := []byte("synthetic_secondary_stripe_key")
	body := loadFixture(t, "04_payment_intent_succeeded.json")

	hdr := http.Header{stripe.SignatureHeader: []string{stripe.ComputeSignatureHeader(primary, now, body)}}
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hdr,
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); err != nil {
		t.Fatalf("VerifySignature(primary) error = %v", err)
	}

	hdrSec := http.Header{stripe.SignatureHeader: []string{stripe.ComputeSignatureHeader(secondary, now, body)}}
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:         hdrSec,
		RawBody:         body,
		PrimarySecret:   primary,
		SecondarySecret: secondary,
		ReplayWindow:    5 * time.Minute,
		Now:             now,
	}); err != nil {
		t.Fatalf("VerifySignature(secondary) error = %v", err)
	}

	hdrExpired := http.Header{stripe.SignatureHeader: []string{stripe.ComputeSignatureHeader(primary, now.Add(-10*time.Minute), body)}}
	if err := stripeAdapter.VerifySignature(t.Context(), adapter.VerifyInput{
		Headers:       hdrExpired,
		RawBody:       body,
		PrimarySecret: primary,
		ReplayWindow:  5 * time.Minute,
		Now:           now,
	}); !errors.Is(err, adapter.ErrTimestampExpired) {
		t.Fatalf("VerifySignature(expired) = %v, want ErrTimestampExpired", err)
	}

	for _, bad := range []string{
		`{"id":"evt_bad_1","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_1","amount":19.99,"currency":"usd"}}}`,
		`{"id":"evt_bad_2","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_2","amount":1e4,"currency":"usd"}}}`,
		`{"id":"evt_bad_3","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_3","amount":-500,"currency":"usd"}}}`,
		`{"id":"evt_bad_4","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_4","amount":500,"currency":"zzz"}}}`,
		`{"id":"evt_bad_5","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_5","amount":100050,"currency":"isk"}}}`,
		`{"id":"evt_bad_6","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_6","amount":150001,"currency":"ugx"}}}`,
		`{"id":"evt_bad_7","type":"payment_intent.succeeded","created":1735689600,"data":{"object":{"id":"pi_bad_7","amount":92233720368547759,"currency":"mga"}}}`,
		`{"id":"evt_bad_8","type":"charge.succeeded","created":1735689600,"data":{"object":{"id":"ch_bad_8","amount":5000,"currency":"usd","captured":true,"balance_transaction":{"fee_details":[{"amount":10,"currency":"usd","type":"stripe_fee"},{"amount":10,"currency":"eur","type":"stripe_fee"}]}}}}`,
	} {
		if _, err := reg.NormalizeAndValidate(t.Context(), adapter.ProviderStripe, adapter.NormalizeInput{
			TenantID:          uuid.Must(uuid.NewV7()),
			Environment:       db.EnvSandbox,
			SourceID:          uuid.Must(uuid.NewV7()),
			RawEventID:        uuid.Must(uuid.NewV7()),
			RawEventCreatedAt: now,
			RawBody:           []byte(bad),
		}); !errors.Is(err, adapter.ErrUnparseablePayload) {
			t.Fatalf("bad payload %s: err = %v, want ErrUnparseablePayload", bad, err)
		}
	}

	if err := reg.ValidateSource(adapter.ProviderStripe, json.RawMessage(`{"unknown":1}`)); !errors.Is(err, adapter.ErrInvalidSourceConfig) {
		t.Fatalf("ValidateSource(unknown) = %v, want ErrInvalidSourceConfig", err)
	}
	if err := reg.ValidateSource(adapter.ProviderStripe, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("ValidateSource({}) error = %v", err)
	}

	// Parity check with ingest.ExtractEventMetadata
	if _, err := ingest.ExtractEventMetadata(ingest.ProviderStripe, nil, []byte(`{"id":12345,"type":"payment_intent.succeeded"}`), nil); !errors.Is(err, ingest.ErrInvalidPayload) {
		t.Fatalf("ingest numeric Stripe id err = %v, want ErrInvalidPayload", err)
	}
}

func stripeEvent(id, eventType, object, previousAttributes string) []byte {
	return []byte(`{"id":"` + id + `","object":"event","created":1735689600,"type":"` + eventType +
		`","data":{"object":` + object + `,"previous_attributes":` + previousAttributes + `}}`)
}

func singleEntry(t *testing.T, res adapter.NormalizationResult) domain.LedgerEntry {
	t.Helper()
	if len(res.LedgerEntries) != 1 {
		t.Fatalf("len(LedgerEntries) = %d, want 1", len(res.LedgerEntries))
	}
	return res.LedgerEntries[0]
}

func TestFailedRefundCreditsOncePerRefund(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	for _, tc := range []struct {
		name, eventType, status, prev string
		wantCredit                    bool
	}{
		{"refund.failed", "refund.failed", "failed", `null`, true},
		{"refund.updated to failed", "refund.updated", "failed", `{"status":"pending"}`, true},
		{"charge.refund.updated to failed", "charge.refund.updated", "failed", `{"status":"succeeded"}`, true},
		{"refund.updated to canceled", "refund.updated", "canceled", `{"status":"requires_action"}`, true},
		{"metadata change on failed refund", "refund.updated", "failed", `{"metadata":{}}`, false},
		{"metadata change on canceled refund", "charge.refund.updated", "canceled", `{"metadata":{}}`, false},
		{"canceled refund becomes failed", "refund.updated", "failed", `{"status":"canceled"}`, false},
		{"refund.updated to succeeded", "refund.updated", "succeeded", `{"status":"pending"}`, false},
		{"refund.created", "refund.created", "pending", `null`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := stripeEvent("evt_syn_rf", tc.eventType,
				`{"id":"re_syn_f1","amount":1500,"currency":"usd","charge":"ch_syn_001","payment_intent":"pi_syn_001","status":"`+tc.status+`"}`, tc.prev)
			class, err := stripe.New().ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
			if err != nil || class.Financial != tc.wantCredit {
				t.Fatalf("ClassifyEvent() = (%+v, %v), want financial=%v", class, err, tc.wantCredit)
			}
			res := normalizeRaw(t, reg, raw)
			if !tc.wantCredit {
				if len(res.LedgerEntries) != 0 {
					t.Fatalf("LedgerEntries = %+v, want none", res.LedgerEntries)
				}
				return
			}
			got := singleEntry(t, res)
			if res.Event.EventType != domain.EventRefundFailed || got.ExternalObjectID != "pi_syn_001" ||
				got.EntryType != domain.EntryRefund || got.Direction != domain.DirectionCredit || got.AmountMinor != 1500 ||
				got.Status != domain.StatusSettled || got.MovementKey != "refund:credit:re_syn_f1" {
				t.Fatalf("(%s, %+v), want refund.failed with a settled 1500 credit keyed refund:credit:re_syn_f1", res.Event.EventType, got)
			}
		})
	}
}

func TestChargeRefundedDecreaseRecordsNoMoney(t *testing.T) {
	t.Parallel()

	res := normalizeRaw(t, newTestRegistry(t), stripeEvent("evt_syn_decrease", "charge.refunded",
		`{"id":"ch_syn_001","payment_intent":"pi_syn_001","amount":5000,"amount_refunded":1000,"currency":"usd","refunds":{"data":[{"id":"re_syn_ok","amount":1000,"status":"succeeded"},{"id":"re_syn_f1","amount":1500,"status":"failed"}]}}`,
		`{"amount_refunded":2500}`))
	if res.Event.EventType != domain.EventRefundFailed || len(res.LedgerEntries) != 0 {
		t.Fatalf("decrease = (%s, %d entries), want (refund.failed, 0 entries)", res.Event.EventType, len(res.LedgerEntries))
	}
	for _, want := range []string{`"amount_minor":1500`, `"direction":"credit"`, `"refund_id":"re_syn_f1"`} {
		if !strings.Contains(string(res.Event.Data), want) {
			t.Fatalf("Event.Data missing %s: %s", want, res.Event.Data)
		}
	}
}

func withAPIVersion(version string, raw []byte) []byte {
	return append([]byte(`{"api_version":"`+version+`",`), raw[1:]...)
}

func TestReleasedHoldIsNotARefund(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	const (
		canceledHold = `"captured":false,"amount_captured":null,"amount_refunded":5000,"refunded":true`
		released     = `"captured":true,"amount_captured":3000,"amount_refunded":2000`
		partialAfter = `"captured":true,"amount_captured":3000,"amount_refunded":3000`
		fullAfter    = `"captured":true,"amount_captured":3000,"amount_refunded":5000,"refunded":true`
		realRefund   = `"refunds":{"data":[{"id":"re_syn_real","amount":1000,"status":"succeeded"},{"id":"re_syn_rel","amount":2000,"status":"succeeded"}]}`
		realFull     = `"refunds":{"data":[{"id":"re_syn_real","amount":3000,"status":"succeeded"},{"id":"re_syn_rel","amount":2000,"status":"succeeded"}]}`
		realFailed   = `"refunds":{"data":[{"id":"re_syn_real","amount":1000,"status":"failed"},{"id":"re_syn_rel","amount":2000,"status":"succeeded"}]}`
		releaseList  = `"refunds":{"data":[{"id":"re_syn_rel","amount":2000,"status":"succeeded"}]}`
		cancelList   = `"refunds":{"data":[{"id":"re_syn_rel","amount":5000,"status":"succeeded"}]}`
		noList       = `"refunds":null`
		key          = "refund:debit:re_syn_real"
	)
	for _, tc := range []struct {
		name, version, charge, refunds, prev string
		wantType                             domain.EventType
		wantReleased                         bool
		wantEntryType                        domain.EntryType
		wantDir                              domain.Direction
		wantAmount                           int64 // 0 means no ledger entry
		wantStatus                           domain.TransactionStatus
		wantKey                              string
		wantRefundID                         string
		wantTotal, wantCharge                int64
		wantPartial                          bool
	}{
		{"hold canceled", "2024-06-20", canceledHold, cancelList, `{"amount_refunded":0,"refunded":false}`, domain.EventPaymentCanceled, true, domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.StatusCanceled, "", "", 0, 5000, false},
		{"hold canceled on basil", "2025-03-31.basil", canceledHold, cancelList, `{"amount_refunded":0}`, domain.EventPaymentCanceled, true, domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.StatusCanceled, "", "", 0, 5000, false},
		{"hold canceled without api_version", "", canceledHold, cancelList, `{"amount_refunded":0}`, domain.EventPaymentCanceled, true, domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.StatusCanceled, "", "", 0, 5000, false},
		{"hold canceled without previous_attributes", "2024-06-20", canceledHold, cancelList, `null`, domain.EventPaymentCanceled, true, domain.EntryAuthorization, domain.DirectionCredit, 5000, domain.StatusCanceled, "", "", 0, 5000, false},
		{"refund before the final capture of a multicapture", "2024-06-20", `"captured":false,"amount_captured":3000,"amount_refunded":1000`, realRefund, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 1000, domain.StatusSettled, key, "re_syn_real", 1000, 3000, true},
		{"multicapture release after prior smaller refund does not double-count", "2024-06-20", `"captured":true,"amount_captured":3000,"amount_refunded":2500`, releaseList, `{"amount_refunded":500}`, domain.EventRefundSucceeded, false, "", "", 0, "", "", "", 500, 3000, true},
		{"multicapture release after prior 1500 refund does not reverse", "2024-06-20", `"captured":true,"amount_captured":3000,"amount_refunded":3500`, releaseList, `{"amount_refunded":1500}`, domain.EventRefundSucceeded, false, "", "", 0, "", "", "", 1500, 3000, true},
		{"multicapture release after prior larger refund with prev captured false", "2024-06-20", `"captured":true,"amount_captured":3000,"amount_refunded":4500`, releaseList, `{"amount_refunded":2500,"captured":false}`, domain.EventRefundSucceeded, false, "", "", 0, "", "", "", 2500, 3000, true},
		{"missing captured is not false", "2024-06-20", `"amount_refunded":5000,"refunded":true`, cancelList, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 5000, domain.StatusReversed, "refund:debit:re_syn_rel", "re_syn_rel", 5000, 5000, false},

		{"release", "2024-06-20", released, releaseList, `{"amount_refunded":0}`, domain.EventUnclassified, true, "", "", 0, "", "", "", 0, 3000, false},
		{"release on acacia", "2025-02-24.acacia", released, releaseList, `{"amount_refunded":0}`, domain.EventUnclassified, true, "", "", 0, "", "", "", 0, 3000, false},
		{"release without previous_attributes", "2024-06-20", released, releaseList, `null`, domain.EventUnclassified, true, "", "", 0, "", "", "", 0, 3000, false},
		{"release without previous_attributes or list", "2024-06-20", released, noList, `null`, domain.EventUnclassified, true, "", "", 0, "", "", "", 0, 3000, false},

		{"partial refund after release", "2024-06-20", partialAfter, realRefund, `{"amount_refunded":2000}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 1000, domain.StatusSettled, key, "re_syn_real", 1000, 3000, true},
		{"partial refund after release without previous_attributes", "2024-06-20", partialAfter, realRefund, `null`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 1000, domain.StatusSettled, key, "re_syn_real", 1000, 3000, true},
		{"partial refund after release without previous_attributes or list", "2024-06-20", partialAfter, noList, `null`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 1000, domain.StatusSettled, "", "", 1000, 3000, true},
		{"full refund after release", "2024-06-20", fullAfter, realFull, `{"amount_refunded":2000,"refunded":false}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 3000, domain.StatusReversed, key, "re_syn_real", 3000, 3000, false},
		{"failed refund after release", "2024-06-20", released, realFailed, `{"amount_refunded":3000}`, domain.EventRefundFailed, false, "", "", 0, "", "", "re_syn_real", 0, 3000, true},
		{"failed refund after release without previous_attributes", "2024-06-20", released, realFailed, `null`, domain.EventUnclassified, true, "", "", 0, "", "", "", 0, 3000, false},

		{"basil total holds only real refunds", "2025-03-31.basil", released, releaseList, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 2000, domain.StatusSettled, "refund:debit:re_syn_rel", "re_syn_rel", 2000, 3000, true},
		{"basil full refund", "2025-03-31.basil", partialAfter, noList, `{"amount_refunded":2000}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 1000, domain.StatusReversed, "", "", 3000, 3000, false},
		{"missing api_version does not subtract", "", released, releaseList, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 2000, domain.StatusSettled, "refund:debit:re_syn_rel", "re_syn_rel", 2000, 3000, true},
		{"unparseable api_version does not subtract", "2024-6-20", released, releaseList, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 2000, domain.StatusSettled, "refund:debit:re_syn_rel", "re_syn_rel", 2000, 3000, true},
		{"missing amount_captured does not subtract", "2024-06-20", `"captured":true,"amount_refunded":2000`, releaseList, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 2000, domain.StatusSettled, "refund:debit:re_syn_rel", "re_syn_rel", 2000, 5000, true},
		{"overcapture does not add", "2024-06-20", `"captured":true,"amount_captured":6000,"amount_refunded":2000`, releaseList, `{"amount_refunded":0}`, domain.EventRefundSucceeded, false, domain.EntryRefund, domain.DirectionDebit, 2000, domain.StatusSettled, "refund:debit:re_syn_rel", "re_syn_rel", 2000, 6000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := stripeEvent("evt_syn_hold", "charge.refunded",
				`{"id":"ch_syn_hold","payment_intent":"pi_syn_hold","amount":5000,"currency":"usd",`+tc.charge+`,`+tc.refunds+`}`, tc.prev)
			if tc.version != "" {
				raw = withAPIVersion(tc.version, raw)
			}

			class, err := stripe.New().ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
			if err != nil || class.CanonicalType != tc.wantType || class.Financial != (tc.wantAmount > 0) {
				t.Errorf("ClassifyEvent() = (%+v, %v), want (%s, financial=%v)", class, err, tc.wantType, tc.wantAmount > 0)
			}

			res := normalizeRaw(t, reg, raw)
			if res.Event.EventType != tc.wantType {
				t.Errorf("EventType = %s, want %s", res.Event.EventType, tc.wantType)
			}
			for name, doc := range map[string]json.RawMessage{"data": res.Event.Data, "metadata": res.Event.Metadata} {
				var got struct {
					RefundID     string `json:"refund_id"`
					Total        int64  `json:"refund_total_minor"`
					ChargeAmount int64  `json:"charge_amount_minor"`
					Partial      bool   `json:"partial_refund"`
				}
				if err := json.Unmarshal(doc, &got); err != nil || got.RefundID != tc.wantRefundID ||
					got.Total != tc.wantTotal || got.ChargeAmount != tc.wantCharge || got.Partial != tc.wantPartial {
					t.Errorf("%s = %s (err %v), want refund_id=%q total=%d charge=%d partial=%t", name, doc, err, tc.wantRefundID, tc.wantTotal, tc.wantCharge, tc.wantPartial)
				}
			}
			if got := strings.Contains(string(res.Event.Metadata), `"hold_released":true`); got != tc.wantReleased {
				t.Errorf("metadata = %s, want hold_released=%t", res.Event.Metadata, tc.wantReleased)
			}

			if tc.wantAmount == 0 {
				if len(res.LedgerEntries) != 0 {
					t.Fatalf("LedgerEntries = %+v, want none", res.LedgerEntries)
				}
				return
			}
			if got := singleEntry(t, res); got.EntryType != tc.wantEntryType || got.Direction != tc.wantDir ||
				got.AmountMinor != tc.wantAmount || got.Status != tc.wantStatus || got.MovementKey != tc.wantKey {
				t.Fatalf("entry = %+v, want %s %s %s of %d keyed %q", got, tc.wantEntryType, tc.wantDir, tc.wantStatus, tc.wantAmount, tc.wantKey)
			}
		})
	}
}

func TestReleasedHoldSequenceIsOrderIndependent(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	charge := func(id, eventType, totals, prev string) []byte {
		return withAPIVersion("2024-06-20", stripeEvent(id, eventType,
			`{"id":"ch_syn_seq","payment_intent":"pi_syn_seq","amount":5000,"amount_captured":3000,"captured":true,"currency":"usd",`+totals+`}`, prev))
	}
	events := [][]byte{
		charge("evt_syn_seq_1", "charge.captured", `"amount_refunded":0`, `{"captured":false}`),
		charge("evt_syn_seq_2", "charge.refunded",
			`"amount_refunded":2000,"refunds":{"data":[{"id":"re_syn_rel","amount":2000,"status":"succeeded"}]}`, `{"amount_refunded":0}`),
		charge("evt_syn_seq_3", "charge.refunded",
			`"amount_refunded":3000,"refunds":{"data":[{"id":"re_syn_real","amount":1000,"status":"succeeded"},{"id":"re_syn_rel","amount":2000,"status":"succeeded"}]}`, `{"amount_refunded":2000}`),
	}
	want := []string{"refund debit 1000 refund:debit:re_syn_real", "settlement credit 3000 settlement:pi_syn_seq"}

	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		var got []string
		for _, i := range order {
			for _, e := range normalizeRaw(t, reg, events[i]).LedgerEntries {
				got = append(got, fmt.Sprintf("%s %s %d %s", e.EntryType, e.Direction, e.AmountMinor, e.MovementKey))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("order %v entries = %q, want %q", order, got, want)
		}
	}
}

func TestTreasurySettlementIsKeyedOncePerObject(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	const key = "treasury:settled:obj_syn"
	for _, tc := range []struct {
		eventType, status string
		amount            int64
		wantStatus        domain.TransactionStatus
		wantKey           string
	}{
		{"treasury.received_credit.created", "succeeded", 5000, domain.StatusSettled, key},
		{"treasury.received_credit.succeeded", "succeeded", 5000, domain.StatusSettled, key},
		{"treasury.received_credit.succeeded", "succeeded", 0, domain.StatusSettled, ""},
		{"treasury.received_credit.created", "failed", 5000, domain.StatusFailed, ""},
		{"treasury.received_credit.failed", "failed", 5000, domain.StatusFailed, ""},
		{"treasury.received_debit.created", "succeeded", 5000, domain.StatusSettled, key},
		{"treasury.outbound_payment.created", "processing", 5000, domain.StatusPending, ""},
		{"treasury.outbound_payment.posted", "posted", 5000, domain.StatusSettled, key},
		{"treasury.outbound_payment.returned", "returned", 5000, domain.StatusReversed, ""},
		{"treasury.outbound_payment.canceled", "canceled", 5000, domain.StatusCanceled, ""},
		{"treasury.inbound_transfer.created", "processing", 5000, domain.StatusPending, ""},
		{"treasury.inbound_transfer.succeeded", "succeeded", 5000, domain.StatusSettled, key},
	} {
		got := singleEntry(t, normalizeRaw(t, reg, stripeEvent("evt_syn_tsy", tc.eventType,
			fmt.Sprintf(`{"id":"obj_syn","amount":%d,"currency":"usd","status":%q}`, tc.amount, tc.status), `null`)))
		if got.AmountMinor != tc.amount || got.Status != tc.wantStatus || got.MovementKey != tc.wantKey {
			t.Errorf("%s (%s, %d) = (%d, %s, %q), want (%d, %s, %q)", tc.eventType, tc.status, tc.amount,
				got.AmountMinor, got.Status, got.MovementKey, tc.amount, tc.wantStatus, tc.wantKey)
		}
	}
}

func TestLivemodeMustMatchEnvironment(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	for _, tc := range []struct {
		livemode    bool
		env         db.Environment
		wantEntries int
	}{
		{false, db.EnvLive, 0},
		{true, db.EnvSandbox, 0},
		{true, db.EnvLive, 1},
		{false, db.EnvSandbox, 1},
	} {
		raw := fmt.Appendf(nil, `{"id":"evt_syn_mode","type":"payment_intent.succeeded","created":1735689600,"livemode":%t,"data":{"object":{"id":"pi_syn_mode","amount":5000,"currency":"usd"}}}`, tc.livemode)
		res := normalizeIn(t, reg, tc.env, raw)
		if res.Event.EventType != domain.EventPaymentSucceeded || res.Event.ExternalObjectID != "pi_syn_mode" || len(res.LedgerEntries) != tc.wantEntries {
			t.Fatalf("livemode=%t in %s = (%s, %s, %d entries), want payment.succeeded with %d entries",
				tc.livemode, tc.env, res.Event.EventType, res.Event.ExternalObjectID, len(res.LedgerEntries), tc.wantEntries)
		}
		var meta struct {
			Mismatch bool `json:"livemode_mismatch"`
		}
		if err := json.Unmarshal(res.Event.Metadata, &meta); err != nil || meta.Mismatch != (tc.wantEntries == 0) {
			t.Fatalf("livemode=%t in %s metadata = %s (err %v), want mismatch=%t", tc.livemode, tc.env, res.Event.Metadata, err, tc.wantEntries == 0)
		}
	}

	// An event type without other metadata still carries the flag.
	res := normalizeIn(t, reg, db.EnvLive, loadFixture(t, "32_unclassified_customer_updated.json"))
	if !strings.Contains(string(res.Event.Metadata), `"livemode_mismatch":true`) {
		t.Fatalf("unclassified mismatch metadata = %s", res.Event.Metadata)
	}
}

func TestManualCaptureSettlesPayment(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	auth := singleEntry(t, normalizeRaw(t, reg, stripeEvent("evt_syn_mc_1", "charge.succeeded",
		`{"id":"ch_syn_mc","payment_intent":"pi_syn_mc","amount":5000,"amount_captured":0,"currency":"usd","captured":false}`, `null`)))
	if auth.EntryType != domain.EntryAuthorization || auth.Status != domain.StatusAuthorized || auth.MovementKey != "" {
		t.Fatalf("uncaptured charge = %+v, want an unkeyed authorization", auth)
	}

	captured := normalizeRaw(t, reg, stripeEvent("evt_syn_mc_2", "charge.captured",
		`{"id":"ch_syn_mc","payment_intent":"pi_syn_mc","amount":5000,"amount_captured":4000,"application_fee_amount":100,"currency":"usd","captured":true,
		"balance_transaction":{"currency":"usd","fee_details":[{"amount":146,"currency":"usd","type":"stripe_fee"}]}}`, `null`))
	if captured.Event.EventType != domain.EventPaymentCaptured || len(captured.LedgerEntries) != 3 {
		t.Fatalf("charge.captured = (%s, %d entries), want (payment.captured, settlement and 2 fees)", captured.Event.EventType, len(captured.LedgerEntries))
	}
	pi := singleEntry(t, normalizeRaw(t, reg, stripeEvent("evt_syn_mc_3", "payment_intent.succeeded",
		`{"id":"pi_syn_mc","amount":5000,"amount_received":4000,"currency":"usd"}`, `null`)))
	for _, got := range []domain.LedgerEntry{captured.LedgerEntries[0], pi} {
		if got.EntryType != domain.EntrySettlement || got.Status != domain.StatusSettled ||
			got.AmountMinor != 4000 || got.MovementKey != "settlement:pi_syn_mc" {
			t.Fatalf("settlement = %+v, want settled 4000 keyed settlement:pi_syn_mc", got)
		}
	}
	if stripeFee, appFee := captured.LedgerEntries[1], captured.LedgerEntries[2]; stripeFee.AmountMinor != 146 || stripeFee.MovementKey != "fee:stripe_fee:pi_syn_mc" ||
		appFee.AmountMinor != 100 || appFee.MovementKey != "fee:application_fee:pi_syn_mc" {
		t.Fatalf("fees = (%+v, %+v), want 146 stripe_fee and 100 application_fee", stripeFee, appFee)
	}
}

func TestAmbiguousEventIdentityIsRejected(t *testing.T) {
	t.Parallel()
	stripeAdapter := stripe.New()

	for _, body := range []string{
		`{"ID":"evt_1","type":"payout.paid"}`,
		`{"id":"evt_1","ID":"evt_2","type":"payout.paid"}`,
		`{"id":"evt_1","TYPE":"payout.paid"}`,
		`{"id":"evt_1","type":"payout.paid","LiveMode":true}`,
		`{"id":1,"type":"payout.paid"}`,
	} {
		if id, err := stripeAdapter.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: []byte(body)}); !errors.Is(err, adapter.ErrInvalidPayload) {
			t.Errorf("ExtractEventID(%s) = (%q, %v), want ErrInvalidPayload", body, id, err)
		}
	}
	for _, body := range []string{
		`{"id":"evt_1"}`,
		`{"id":"evt_1","type":null}`,
		`{"id":"evt_1","type":7}`,
		`{"id":"evt_1","type":"payout.paid "}`,
		`{"id":"evt_1","TYPE":"payout.paid"}`,
		`{"id":"evt_1","type":"payout.paid","TYPE":"payout.failed"}`,
	} {
		if class, err := stripeAdapter.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: []byte(body)}); !errors.Is(err, adapter.ErrInvalidPayload) {
			t.Errorf("ClassifyEvent(%s) = (%+v, %v), want ErrInvalidPayload", body, class, err)
		}
	}
}

func TestZeroAmountStatusEntriesDoNotClaimMovementKeys(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	for _, raw := range [][]byte{
		stripeEvent("evt_syn_zero_1", "charge.refunded",
			`{"id":"ch_syn_001","amount":5000,"amount_refunded":5000,"refunded":true,"currency":"usd","refunds":{"data":[{"id":"re_syn_001","amount":5000,"status":"succeeded"}]}}`,
			`{"receipt_url":null}`),
		stripeEvent("evt_syn_zero_2", "transfer.reversed",
			`{"id":"tr_syn_001","amount":5000,"amount_reversed":5000,"reversed":true,"currency":"usd","reversals":{"data":[{"id":"trr_syn_001","amount":5000}]}}`,
			`{"metadata":{}}`),
	} {
		if got := singleEntry(t, normalizeRaw(t, reg, raw)); got.AmountMinor != 0 || got.MovementKey != "" {
			t.Fatalf("zero-amount entry = (%d, %q), want (0, no key)", got.AmountMinor, got.MovementKey)
		}
	}
}

func TestDisputeEscalatedInquiryAndPartialLoss(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	for _, amount := range []int64{5000, 2000} { // full and partial dispute of a 5000 charge
		object := func(status string) string {
			return fmt.Sprintf(`{"id":"dp_syn_esc","amount":%d,"currency":"usd","charge":"ch_syn_001","payment_intent":"pi_syn_001","status":%q}`, amount, status)
		}
		opened := normalizeRaw(t, reg, stripeEvent("evt_syn_esc_1", "charge.dispute.created", object("warning_needs_response"), `null`))
		if opened.Event.EventType != domain.EventDisputeCreated || len(opened.LedgerEntries) != 0 {
			t.Fatalf("inquiry = (%s, %d entries), want (dispute.created, 0 entries)", opened.Event.EventType, len(opened.LedgerEntries))
		}

		debit := singleEntry(t, normalizeRaw(t, reg, stripeEvent("evt_syn_esc_2", "charge.dispute.funds_withdrawn", object("needs_response"), `null`)))
		if debit.Direction != domain.DirectionDebit || debit.AmountMinor != amount ||
			debit.Status != domain.StatusSettled || debit.MovementKey != "dispute:debit:dp_syn_esc" {
			t.Fatalf("funds_withdrawn entry = %+v, want settled debit of %d", debit, amount)
		}

		lost := singleEntry(t, normalizeRaw(t, reg, stripeEvent("evt_syn_esc_3", "charge.dispute.closed", object("lost"), `null`)))
		if lost.Direction != domain.DirectionDebit || lost.AmountMinor != 0 ||
			lost.Status != domain.StatusSettled || lost.MovementKey != "dispute:lost:dp_syn_esc" {
			t.Fatalf("closed(lost) entry = %+v, want settled zero-amount debit", lost)
		}
		for _, want := range []string{`"dispute_outcome":"lost"`, fmt.Sprintf(`"dispute_amount_minor":%d`, amount)} {
			if !strings.Contains(string(lost.Metadata), want) {
				t.Fatalf("closed(lost) metadata missing %s: %s", want, lost.Metadata)
			}
		}
	}
}

func TestDualSubscribedPaymentAndChargeShareMovementKeys(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	pi := normalizeFixture(t, reg, "07_payment_intent_succeeded_connect_app_fee.json").LedgerEntries
	// Two stripe_fee lines must reach the ledger as one entry because they share one key.
	ch := normalizeRaw(t, reg, stripeEvent("evt_syn_dual_ch", "charge.succeeded",
		`{"id":"ch_syn_connect_007","payment_intent":"pi_syn_connect_007","amount":10000,"amount_captured":10000,"application_fee_amount":250,"currency":"usd","captured":true,
		"balance_transaction":{"fee":600,"currency":"usd","fee_details":[
			{"amount":320,"currency":"usd","type":"stripe_fee"},
			{"amount":250,"currency":"usd","type":"application_fee"},
			{"amount":30,"currency":"usd","type":"stripe_fee"}]}}`, `null`)).LedgerEntries

	if len(pi) != 2 || len(ch) != 3 {
		t.Fatalf("entry counts = (%d, %d), want (2, 3)", len(pi), len(ch))
	}
	stripeFee, appFee := ch[1], ch[2]
	if pi[0].MovementKey != "settlement:pi_syn_connect_007" || ch[0].MovementKey != pi[0].MovementKey {
		t.Fatalf("settlement keys = (%q, %q), want identical", pi[0].MovementKey, ch[0].MovementKey)
	}
	if pi[1].MovementKey != "fee:application_fee:pi_syn_connect_007" || appFee.MovementKey != pi[1].MovementKey {
		t.Fatalf("application fee keys = (%q, %q), want identical", pi[1].MovementKey, appFee.MovementKey)
	}
	if stripeFee.MovementKey != "fee:stripe_fee:pi_syn_connect_007" || stripeFee.AmountMinor != 350 {
		t.Fatalf("stripe fee = (%q, %d), want its own key and the 350 total", stripeFee.MovementKey, stripeFee.AmountMinor)
	}
}

func TestStripeWireAmountsNormalizeToISO4217(t *testing.T) {
	t.Parallel()
	reg := newTestRegistry(t)

	for _, tc := range []struct {
		name, eventType, object, prev string
		want                          []int64
	}{
		{"isk payment", "payment_intent.succeeded", `{"id":"pi_1","amount":100000,"application_fee_amount":5000,"currency":"isk"}`, `null`, []int64{1000, 50}},
		{"ugx payment", "payment_intent.succeeded", `{"id":"pi_1","amount":150000,"currency":"ugx"}`, `null`, []int64{1500}},
		{"mga capturable", "payment_intent.amount_capturable_updated", `{"id":"pi_1","amount":30,"amount_capturable":25,"currency":"mga"}`, `null`, []int64{2500}},
		{"isk charge with usd fees", "charge.succeeded", `{"id":"ch_1","amount":100000,"currency":"isk","captured":true,"balance_transaction":{"fee":45,"currency":"usd"}}`, `null`, []int64{1000, 45}},
		{"usd charge with isk fee detail", "charge.succeeded", `{"id":"ch_1","amount":900,"currency":"usd","captured":true,"balance_transaction":{"currency":"isk","fee_details":[{"amount":4500,"type":"stripe_fee"}]}}`, `null`, []int64{900, 45}},
		{"isk refund delta", "charge.refunded", `{"id":"ch_1","amount":100000,"amount_refunded":30000,"currency":"isk"}`, `{"amount_refunded":10000}`, []int64{200}},
		{"mga refund from list", "charge.refunded", `{"id":"ch_1","amount":100,"amount_refunded":30,"currency":"mga","refunds":{"data":[{"id":"re_1","amount":20}]}}`, `null`, []int64{2000}},
		{"ugx dispute", "charge.dispute.funds_withdrawn", `{"id":"dp_1","amount":150000,"currency":"ugx"}`, `null`, []int64{1500}},
		{"isk transfer", "transfer.created", `{"id":"tr_1","amount":100000,"currency":"isk"}`, `null`, []int64{1000}},
		{"isk reversal delta", "transfer.reversed", `{"id":"tr_1","amount":100000,"amount_reversed":30000,"currency":"isk"}`, `{"amount_reversed":10000}`, []int64{200}},
		{"mga payout", "payout.paid", `{"id":"po_1","amount":25,"currency":"mga"}`, `null`, []int64{2500}},
		{"isk treasury", "treasury.received_credit.succeeded", `{"id":"rc_1","amount":100000,"currency":"isk"}`, `null`, []int64{1000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := normalizeRaw(t, reg, stripeEvent("evt_syn_wire", tc.eventType, tc.object, tc.prev))
			got := make([]int64, len(res.LedgerEntries))
			for i, entry := range res.LedgerEntries {
				got[i] = entry.AmountMinor
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("amounts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestStripeV2ThinEventExtractAndClassify(t *testing.T) {
	t.Parallel()
	a := stripe.New()
	raw := []byte(`{"id":"evt_v2_001","object":"v2.core.event","type":"v1.billing.meter.error_report_triggered","created":"2026-03-01T12:00:00.000Z","livemode":false}`)

	id, err := a.ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: raw})
	if err != nil {
		t.Fatalf("ExtractEventID(v2) error = %v", err)
	}
	if id != "evt_v2_001" {
		t.Fatalf("ExtractEventID(v2) = %q, want evt_v2_001", id)
	}

	cls, err := a.ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: raw})
	if err != nil {
		t.Fatalf("ClassifyEvent(v2) error = %v", err)
	}
	if cls.ProviderEventType != "v1.billing.meter.error_report_triggered" || cls.CanonicalType != domain.EventUnclassified || cls.Financial {
		t.Fatalf("ClassifyEvent(v2) = %+v, want unclassified non-financial", cls)
	}
}
