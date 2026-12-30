package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
)

func TestNormalizeName(t *testing.T) {
	t.Parallel()

	longest := strings.Repeat("é", MaxNameLength)
	for raw, want := range map[string]string{"  ops  ": "ops", longest: longest} {
		if got, err := NormalizeName(raw); err != nil || got != want {
			t.Errorf("NormalizeName(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", longest + "é", "a\x1bb", "a\nb", "\xff"} {
		if _, err := NormalizeName(bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("NormalizeName(%q) err = %v, want ErrInvalidName", bad, err)
		}
	}
}

func TestCurrencyParsingAndValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		want Currency
	}{
		{raw: "usd", want: CurrencyUSD},
		{raw: " EUR ", want: CurrencyEUR},
		{raw: "Gbp", want: CurrencyGBP},
		{raw: "jpy", want: CurrencyJPY},
		{raw: "KRW", want: "KRW"},
		{raw: "KWD", want: "KWD"},
		{raw: "MGA", want: "MGA"},
		{raw: "cad", want: "CAD"},
		{raw: "ANG", want: "ANG"},
	} {
		got, err := ParseCurrency(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParseCurrency(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("%s.Validate() error = %v", got, err)
		}
	}

	for _, bad := range []string{"", "US", "USDD", "123", "XAU", "XXX", "XTS", "BTC", "ZZZ"} {
		if _, err := ParseCurrency(bad); !errors.Is(err, ErrInvalidCurrency) {
			t.Fatalf("ParseCurrency(%q) err = %v, want ErrInvalidCurrency", bad, err)
		}
	}

	for _, bad := range []Currency{"", "usd", " USD", "ZZZ"} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalidCurrency) {
			t.Fatalf("Currency(%q).Validate() err = %v, want ErrInvalidCurrency", string(bad), err)
		}
	}

	var c Currency
	if err := json.Unmarshal([]byte(`"gbp"`), &c); err != nil || c != CurrencyGBP {
		t.Fatalf("UnmarshalJSON(gbp) = (%q, %v), want (GBP, nil)", c, err)
	}
	if err := json.Unmarshal([]byte(`123`), &c); !errors.Is(err, ErrInvalidCurrency) {
		t.Fatalf("UnmarshalJSON(123) err = %v, want ErrInvalidCurrency", err)
	}
}

func TestMoneyArithmeticAndJSONParsing(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		op      func(a, b int64) (int64, error)
		a, b    int64
		want    int64
		wantErr error
	}{
		{name: "add", op: CheckedAddInt64, a: 2450, b: 500, want: 2950},
		{name: "add overflow", op: CheckedAddInt64, a: math.MaxInt64, b: 1, wantErr: ErrAmountOverflow},
		{name: "add underflow", op: CheckedAddInt64, a: math.MinInt64, b: -1, wantErr: ErrAmountOverflow},
		{name: "sub", op: CheckedSubInt64, a: 2450, b: 500, want: 1950},
		{name: "sub overflow", op: CheckedSubInt64, a: math.MaxInt64, b: -1, wantErr: ErrAmountOverflow},
		{name: "sub underflow", op: CheckedSubInt64, a: math.MinInt64, b: 1, wantErr: ErrAmountOverflow},
		{name: "mul", op: CheckedMulInt64, a: 2450, b: 100, want: 245000},
		{name: "mul negative", op: CheckedMulInt64, a: -5, b: 100, want: -500},
		{name: "mul by zero", op: CheckedMulInt64, a: math.MaxInt64, b: 0, want: 0},
		{name: "mul zero", op: CheckedMulInt64, a: 0, b: math.MinInt64, want: 0},
		{name: "mul largest x100", op: CheckedMulInt64, a: math.MaxInt64 / 100, b: 100, want: math.MaxInt64 / 100 * 100},
		{name: "mul overflow", op: CheckedMulInt64, a: math.MaxInt64/100 + 1, b: 100, wantErr: ErrAmountOverflow},
		{name: "mul underflow", op: CheckedMulInt64, a: math.MinInt64/100 - 1, b: 100, wantErr: ErrAmountOverflow},
		{name: "mul min by -1", op: CheckedMulInt64, a: math.MinInt64, b: -1, wantErr: ErrAmountOverflow},
		{name: "mul -1 by min", op: CheckedMulInt64, a: -1, b: math.MinInt64, wantErr: ErrAmountOverflow},
	} {
		got, err := tc.op(tc.a, tc.b)
		if !errors.Is(err, tc.wantErr) || got != tc.want {
			t.Fatalf("%s(%d, %d) = (%d, %v), want (%d, %v)", tc.name, tc.a, tc.b, got, err, tc.want, tc.wantErr)
		}
	}

	for _, tc := range []struct {
		amount  int64
		wantErr error
	}{
		{amount: 0},
		{amount: MaxSafeAmountMinor},
		{amount: MaxSafeAmountMinor + 1, wantErr: ErrInvalidAmount},
		{amount: math.MaxInt64, wantErr: ErrInvalidAmount},
		{amount: -1, wantErr: ErrInvalidAmount},
		{amount: math.MinInt64, wantErr: ErrInvalidAmount},
	} {
		if err := (Money{AmountMinor: tc.amount, Currency: CurrencyUSD}).ValidateNonNegative(); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ValidateNonNegative(%d) err = %v, want %v", tc.amount, err, tc.wantErr)
		}
	}

	// Strict canonical JSON integer parsing
	for _, good := range []struct {
		in   json.Number
		want int64
	}{
		{in: "0", want: 0},
		{in: "2450", want: 2450},
		{in: "-500", want: -500},
		{in: "9007199254740993", want: 9007199254740993},
	} {
		got, parseErr := ParseAmountMinorJSON(good.in)
		if parseErr != nil || got != good.want {
			t.Fatalf("ParseAmountMinorJSON(%q) = (%d, %v), want (%d, nil)", good.in, got, parseErr, good.want)
		}
	}
	for _, bad := range []json.Number{"", "19.99", "500.0", "1e2", "01", "+10", "-0", " 10", "10 ", "99999999999999999999"} {
		if _, parseErr := ParseAmountMinorJSON(bad); !errors.Is(parseErr, ErrInvalidAmount) {
			t.Fatalf("ParseAmountMinorJSON(%q) err = %v, want ErrInvalidAmount", bad, parseErr)
		}
	}
}

func TestTransactionStatusTransitions(t *testing.T) {
	t.Parallel()

	allowed := map[[2]TransactionStatus]bool{
		// Initialization from empty
		{"", StatusPending}:    true,
		{"", StatusAuthorized}: true,
		{"", StatusCaptured}:   true,
		{"", StatusSettled}:    true,
		{"", StatusFailed}:     true,
		{"", StatusCanceled}:   true,
		{"", StatusReversed}:   true,

		// pending -> any
		{StatusPending, StatusPending}:    true,
		{StatusPending, StatusAuthorized}: true,
		{StatusPending, StatusCaptured}:   true,
		{StatusPending, StatusSettled}:    true,
		{StatusPending, StatusFailed}:     true,
		{StatusPending, StatusCanceled}:   true,
		{StatusPending, StatusReversed}:   true,

		// authorized -> anything except pending
		{StatusAuthorized, StatusAuthorized}: true,
		{StatusAuthorized, StatusCaptured}:   true,
		{StatusAuthorized, StatusSettled}:    true,
		{StatusAuthorized, StatusFailed}:     true,
		{StatusAuthorized, StatusCanceled}:   true,
		{StatusAuthorized, StatusReversed}:   true,

		// captured -> captured | settled | reversed
		{StatusCaptured, StatusCaptured}: true,
		{StatusCaptured, StatusSettled}:  true,
		{StatusCaptured, StatusReversed}: true,

		// failed -> retryable payment_intent transitions and out-of-order refunds
		{StatusFailed, StatusFailed}:     true,
		{StatusFailed, StatusAuthorized}: true,
		{StatusFailed, StatusCaptured}:   true,
		{StatusFailed, StatusSettled}:    true,
		{StatusFailed, StatusCanceled}:   true,
		{StatusFailed, StatusReversed}:   true,

		// settled -> settled | reversed only
		{StatusSettled, StatusSettled}:  true,
		{StatusSettled, StatusReversed}: true,

		// absorbing states -> self only
		{StatusCanceled, StatusCanceled}: true,
		{StatusReversed, StatusReversed}: true,
	}

	allStatuses := []TransactionStatus{
		StatusPending, StatusAuthorized, StatusCaptured, StatusSettled,
		StatusFailed, StatusCanceled, StatusReversed,
	}
	for _, from := range append([]TransactionStatus{""}, allStatuses...) {
		for _, to := range allStatuses {
			got := CanTransition(from, to)
			want := allowed[[2]TransactionStatus{from, to}]
			if got != want {
				t.Fatalf("CanTransition(%q -> %q) = %t, want %t", from, to, got, want)
			}
		}
	}

	if CanTransition(StatusPending, "bogus") {
		t.Fatal("CanTransition allowed invalid target status")
	}
	if !StatusSettled.IsTerminal() || StatusCaptured.IsTerminal() {
		t.Fatal("StatusSettled must be terminal and StatusCaptured must not be")
	}
}

func TestCanonicalEventAndLedgerEntryValidationAndRedaction(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	evt := CanonicalEvent{
		TenantID:          uuid.Must(uuid.NewV7()),
		Environment:       db.EnvSandbox,
		SourceID:          uuid.Must(uuid.NewV7()),
		RawEventID:        uuid.Must(uuid.NewV7()),
		RawEventCreatedAt: now,
		Provider:          "stripe",
		ProviderEventType: "charge.succeeded",
		ExternalEventID:   "evt_017",
		EventType:         EventPaymentSucceeded,
		ExternalObjectID:  "ch_017",
		OccurredAt:        now,
		Data:              json.RawMessage(`{"amount_minor":2450,"currency":"USD","secret_note":"never_log_this_payload"}`),
		Metadata:          json.RawMessage(`{"internal_note":"never_log_this_meta"}`),
	}

	if err := evt.ValidateNormalized(); err != nil {
		t.Fatalf("ValidateNormalized() error = %v", err)
	}
	if err := evt.Validate(); !errors.Is(err, ErrInvalidCanonicalEvent) {
		t.Fatalf("Validate(nil ID) err = %v, want ErrInvalidCanonicalEvent", err)
	}
	evt.ID = uuid.Must(uuid.NewV7())
	if err := evt.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	entry := LedgerEntry{
		TenantID:         evt.TenantID,
		Environment:      evt.Environment,
		SourceID:         evt.SourceID,
		ExternalObjectID: "ch_017",
		EntryType:        EntrySettlement,
		Direction:        DirectionCredit,
		AmountMinor:      2450,
		Currency:         CurrencyUSD,
		Status:           StatusSettled,
		OccurredAt:       now,
		Metadata:         json.RawMessage(`{"secret_meta":"never_log_entry_meta"}`),
	}
	if err := entry.ValidateNormalized(); err != nil {
		t.Fatalf("LedgerEntry.ValidateNormalized() error = %v", err)
	}
	tooLarge := entry
	tooLarge.AmountMinor = MaxSafeAmountMinor + 1
	if err := tooLarge.ValidateNormalized(); !errors.Is(err, ErrInvalidLedgerEntry) || !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("ValidateNormalized(MaxSafeAmountMinor+1) err = %v, want ErrInvalidLedgerEntry and ErrInvalidAmount", err)
	}
	returned := entry
	returned.Status = StatusReversed
	if err := returned.ValidateNormalized(); !errors.Is(err, ErrInvalidLedgerEntry) {
		t.Fatalf("ValidateNormalized(reversed settlement credit) err = %v, want ErrInvalidLedgerEntry", err)
	}
	returned.Direction = DirectionDebit
	if err := returned.ValidateNormalized(); err != nil {
		t.Fatalf("ValidateNormalized(reversed settlement debit) error = %v", err)
	}
	if raw, err := json.Marshal(entry); err != nil || strings.Contains(string(raw), "movement_key") {
		t.Fatalf("Marshal(empty MovementKey) = (%s, %v), want movement_key omitted", raw, err)
	}
	for _, bad := range []string{" fee:pi_017", "fee:\x00", strings.Repeat("k", MaxExternalIDLength+1)} {
		badKey := entry
		badKey.MovementKey = bad
		if err := badKey.ValidateNormalized(); !errors.Is(err, ErrInvalidLedgerEntry) {
			t.Fatalf("ValidateNormalized(MovementKey %q) err = %v, want ErrInvalidLedgerEntry", bad, err)
		}
	}
	entry.MovementKey = "settlement:pi_017"
	entry.ID = uuid.Must(uuid.NewV7())
	entry.CanonicalEventID = evt.ID
	if err := entry.Validate(); err != nil {
		t.Fatalf("LedgerEntry.Validate() error = %v", err)
	}

	// Verify slog redaction keeps Data/Metadata payloads out of structured logs.
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	logger.Info("check", slog.Any("event", evt), slog.Any("entry", entry))
	out := buf.String()
	for _, leaked := range []string{"never_log_this_payload", "never_log_this_meta", "never_log_entry_meta"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("structured log leaked %q: %s", leaked, out)
		}
	}

	if !strings.Contains(out, `"movement_key":"settlement:pi_017"`) {
		t.Fatalf("structured log missing movement_key: %s", out)
	}

	if raw, err := MarshalJSONBObject(map[string]any{"amount_minor": int64(2450)}); err != nil || string(raw) != `{"amount_minor":2450}` {
		t.Fatalf("MarshalJSONBObject() = (%s, %v)", raw, err)
	}
	for _, bad := range []map[string]any{nil, {"a": "bad\x00byte"}, {"a": func() {}}} {
		if _, err := MarshalJSONBObject(bad); err == nil {
			t.Fatalf("MarshalJSONBObject(%v) succeeded, want error", bad)
		}
	}

	// Verify NUL rejection in JSONB validation.
	if err := ValidateJSONBObject(json.RawMessage(`{"a":"bad\u0000byte"}`)); err == nil {
		t.Fatal("ValidateJSONBObject allowed Unicode NUL")
	}
	if err := ValidateJSONBObject(json.RawMessage(`[]`)); err == nil {
		t.Fatal("ValidateJSONBObject allowed JSON array")
	}
	if err := ValidateProviderSlug("Stripe"); !errors.Is(err, ErrInvalidProviderSlug) {
		t.Fatalf("ValidateProviderSlug(uppercase) err = %v, want ErrInvalidProviderSlug", err)
	}
	if err := EventType("single").Validate(); !errors.Is(err, ErrInvalidEventType) {
		t.Fatalf("EventType(single) err = %v, want ErrInvalidEventType", err)
	}
}
