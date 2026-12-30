package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/living-metal/bronze/internal/domain"
)

func paymentAttrs() EventAttributes {
	return EventAttributes{
		Provider:         "synthetic",
		EventType:        "payment.succeeded",
		ExternalObjectID: "ch_017",
		Entries: []EntryAmount{
			{Currency: "USD", Direction: "credit", Status: "captured", AmountMinor: 2450},
			{Currency: "USD", Direction: "debit", Status: "settled", AmountMinor: 75},
		},
	}
}

func accountAttrs() EventAttributes {
	return EventAttributes{Provider: "synthetic", EventType: "account.updated", ExternalObjectID: "acct_1"}
}

func TestFilterMatches(t *testing.T) {
	t.Parallel()

	payment, account := paymentAttrs(), accountAttrs()
	for _, tc := range []struct {
		name   string
		filter string
		attrs  EventAttributes
		want   bool
	}{
		{"empty matches financial", `{}`, payment, true},
		{"empty matches non-financial", `{}`, account, true},
		{"empty matches zero attributes", `{}`, EventAttributes{}, true},
		{"empty list is not a criterion", `{"currencies":[]}`, account, true},

		{"provider", `{"providers":["stripe","synthetic"]}`, payment, true},
		{"other provider", `{"providers":["stripe"]}`, payment, false},
		{"object", `{"external_object_ids":["ch_017"]}`, payment, true},
		{"other object", `{"external_object_ids":["ch_018"]}`, payment, false},
		{"currency", `{"currencies":["EUR","USD"]}`, payment, true},
		{"other currency", `{"currencies":["EUR"]}`, payment, false},
		{"currency on non-financial", `{"currencies":["USD"]}`, account, false},
		{"direction matches any entry", `{"directions":["debit"]}`, payment, true},
		{"direction on non-financial", `{"directions":["debit"]}`, account, false},
		{"status", `{"statuses":["captured","settled"]}`, payment, true},
		{"other status", `{"statuses":["failed"]}`, payment, false},

		{"min inclusive", `{"currencies":["USD"],"min_amount_minor":2450}`, payment, true},
		{"below min", `{"currencies":["USD"],"min_amount_minor":2451}`, payment, false},
		{"max inclusive", `{"currencies":["USD"],"max_amount_minor":2450}`, payment, true},
		{"above max", `{"currencies":["USD"],"directions":["credit"],"max_amount_minor":2449}`, payment, false},
		{"max matches any entry", `{"currencies":["USD"],"max_amount_minor":100}`, payment, true},
		{"no entry within both bounds", `{"currencies":["USD"],"min_amount_minor":100,"max_amount_minor":2000}`, payment, false},
		{"sale amount does not satisfy fee direction", `{"currencies":["USD"],"directions":["debit"],"min_amount_minor":1000}`, payment, false},
		{"fee direction and amount on one entry", `{"currencies":["USD"],"directions":["debit"],"min_amount_minor":75}`, payment, true},
		{"direction and status on different entries", `{"directions":["debit"],"statuses":["captured"]}`, payment, false},
		{"zero min on non-financial", `{"currencies":["USD"],"min_amount_minor":0}`, account, false},
		{"max on non-financial", `{"currencies":["USD"],"max_amount_minor":100}`, account, false},
		{"mixed currency entries compare only target currency", `{"currencies":["USD"],"min_amount_minor":2000}`, EventAttributes{
			Provider: "stripe", EventType: "payment.succeeded",
			Entries: []EntryAmount{
				{Currency: "USD", Direction: "credit", Status: "settled", AmountMinor: 1000},
				{Currency: "JPY", Direction: "credit", Status: "settled", AmountMinor: 50000},
			},
		}, false},

		{"all criteria", `{"providers":["synthetic"],"event_types":["payment.*"],"external_object_ids":["ch_017"],
			"currencies":["USD"],"directions":["credit"],"statuses":["captured"],
			"min_amount_minor":1,"max_amount_minor":3000}`, payment, true},
		{"one criterion fails", `{"providers":["synthetic"],"event_types":["payment.*"],"currencies":["EUR"]}`, payment, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, err := ParseAndValidateFilter(json.RawMessage(tc.filter))
			if err != nil {
				t.Fatalf("ParseAndValidateFilter() error = %v", err)
			}
			if got := f.Matches(tc.attrs); got != tc.want {
				t.Fatalf("Matches() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestFilterEventTypePatterns(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		pattern, eventType string
		want               bool
	}{
		{"*", "payment.succeeded", true},
		{"*", "", false},
		{"payment.*", "payment.succeeded", true},
		{"payment.*", "payment.failed", true},
		{"payment.*", "payment_intent.succeeded", false},
		{"payment.*", "payment", false},
		{"payment.*", "treasury.payment.created", false},
		{"treasury.*", "treasury.credit.received", true},
		{"treasury.credit.*", "treasury.credit.received", true},
		{"treasury.credit.*", "treasury.debit.received", false},
		{"payment.succeeded", "payment.succeeded", true},
		{"payment.succeeded", "payment.succeeded.late", false},
	} {
		f, err := ParseAndValidateFilter(json.RawMessage(fmt.Sprintf(`{"event_types":[%q]}`, tc.pattern)))
		if err != nil {
			t.Fatalf("pattern %q: %v", tc.pattern, err)
		}
		if got := f.Matches(EventAttributes{EventType: tc.eventType}); got != tc.want {
			t.Errorf("%q matches %q = %t, want %t", tc.pattern, tc.eventType, got, tc.want)
		}
	}
}

func TestParseAndValidateFilterRejects(t *testing.T) {
	t.Parallel()

	tooMany := `{"external_object_ids":["a"` + strings.Repeat(`,"a"`, MaxFilterListEntries) + `]}`
	for _, raw := range []string{
		`null`, `[]`, `"x"`, `{`, `{} {}`, `{}x`,
		`{"unknown":1}`, `{"Currencies":["USD"]}`, `{"currencies":null}`, `{"min_amount_minor":null}`,
		`{"currencies":"USD"}`, `{"providers":[null]}`,
		"{\"external_object_ids\":[\"a\\u0000b\"]}", "{\"external_object_ids\":[\"\xff\"]}", tooMany,
		`{"external_object_ids":[""]}`, `{"external_object_ids":[" a"]}`,
		`{"providers":["Stripe"]}`, `{"providers":["s"]}`,
		`{"event_types":[""]}`, `{"event_types":["payment"]}`, `{"event_types":["payment*"]}`,
		`{"event_types":["pay*.succeeded"]}`, `{"event_types":[".*"]}`, `{"event_types":["*.*"]}`,
		`{"event_types":["*.succeeded"]}`, `{"event_types":["payment..*"]}`, `{"event_types":["Payment.*"]}`,
		`{"currencies":["ZZZ"]}`, `{"currencies":["US"]}`,
		`{"directions":["in"]}`, `{"statuses":["paid"]}`,
		`{"min_amount_minor":-1}`, `{"max_amount_minor":-1}`,
		`{"min_amount_minor":9007199254740992}`, `{"max_amount_minor":9007199254740992}`,
		`{"min_amount_minor":1.5}`, `{"min_amount_minor":1e3}`, `{"min_amount_minor":"1"}`,
		`{"min_amount_minor":2,"max_amount_minor":1}`,
		`{"min_amount_minor":1000}`,
		`{"max_amount_minor":1000}`,
		`{"currencies":["USD","EUR"],"min_amount_minor":1000}`,
	} {
		if _, err := ParseAndValidateFilter(json.RawMessage(raw)); !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("ParseAndValidateFilter(%.80q) error = %v, want ErrInvalidFilter", raw, err)
		}
	}
}

func TestFilterCanonicalJSON(t *testing.T) {
	t.Parallel()

	maxList := `{"external_object_ids":["a"` + strings.Repeat(`,"a"`, MaxFilterListEntries-1) + `]}`
	for raw, want := range map[string]string{
		"":                      `{}`,
		`{}`:                    `{}`,
		`{"providers":[]}`:      `{}`,
		maxList:                 `{"external_object_ids":["a"]}`,
		`{"event_types":["*"]}`: `{"event_types":["*"]}`,
		`{"max_amount_minor":9007199254740991,"min_amount_minor":0,"currencies":["usd","USD"]}`: `{"currencies":["USD"],"min_amount_minor":0,"max_amount_minor":9007199254740991}`,
	} {
		f, err := ParseAndValidateFilter(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		canonical, err := f.CanonicalJSON()
		if err != nil || string(canonical) != want {
			t.Fatalf("CanonicalJSON(%q) = (%s, %v), want %s", raw, canonical, err, want)
		}
		if err = domain.ValidateJSONBObject(canonical); err != nil {
			t.Fatalf("canonical JSON is not JSONB safe: %v", err)
		}
		again, err := ParseAndValidateFilter(canonical)
		if err != nil || !reflect.DeepEqual(again, f) {
			t.Fatalf("round trip = (%+v, %v), want %+v", again, err, f)
		}
	}

	if f, err := ParseAndValidateFilter(json.RawMessage(" \n\t")); err != nil || !reflect.DeepEqual(f, Filter{}) {
		t.Fatalf("whitespace-only input = (%+v, %v), want empty filter", f, err)
	}

	// A hand-built filter is validated too, and its lists are left alone.
	built := Filter{Currencies: []string{"USD", "EUR"}}
	if _, err := built.CanonicalJSON(); err != nil || built.Currencies[0] != "USD" {
		t.Fatalf("CanonicalJSON() mutated its receiver or failed: %v, %v", built, err)
	}
	if _, err := (Filter{Statuses: []string{"paid"}}).CanonicalJSON(); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("CanonicalJSON() error = %v, want ErrInvalidFilter", err)
	}
}
