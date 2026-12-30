// Package routing decides which canonical events a delivery route receives.
package routing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/living-metal/bronze/internal/domain"
)

// MaxFilterListEntries bounds each list in a Filter.
const MaxFilterListEntries = 64

// ErrInvalidFilter indicates a route filter that is malformed or violates filter constraints.
var ErrInvalidFilter = errors.New("invalid route filter")

// Filter declares which events a route receives. Criteria are AND-ed and the values inside
// one list are OR-ed. An omitted or empty criterion is not applied, so {} matches every event.
// Currency, direction, status and amount criteria must all hold on the same ledger entry.
type Filter struct {
	Providers []string `json:"providers,omitempty"`
	// EventTypes holds exact canonical types, "*", or trailing wildcards such as "payment.*",
	// which match every type below that prefix at any depth.
	EventTypes        []string `json:"event_types,omitempty"`
	ExternalObjectIDs []string `json:"external_object_ids,omitempty"`
	Currencies        []string `json:"currencies,omitempty"`
	Directions        []string `json:"directions,omitempty"`
	Statuses          []string `json:"statuses,omitempty"`
	// MinAmountMinor and MaxAmountMinor are inclusive minor-unit bounds. To avoid comparing
	// across currencies, setting either bound requires Currencies to name exactly one currency.
	MinAmountMinor *int64 `json:"min_amount_minor,omitempty"`
	MaxAmountMinor *int64 `json:"max_amount_minor,omitempty"`
}

// EntryAmount holds the attributes of a single ledger entry that entry-level criteria evaluate.
type EntryAmount struct {
	Currency    string // ISO-4217
	Direction   string
	Status      string
	AmountMinor int64
}

// EventAttributes is the normalized event metadata that Filter.Matches evaluates.
type EventAttributes struct {
	Provider         string
	EventType        string
	ExternalObjectID string
	Entries          []EntryAmount // empty for non-financial events
}

// ParseAndValidateFilter strictly decodes raw and returns the normalized filter: currencies
// uppercased, lists sorted and deduplicated. Empty or whitespace-only input means {}.
func ParseAndValidateFilter(raw json.RawMessage) (Filter, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Filter{}, nil
	}
	// Also rejects trailing tokens, invalid UTF-8 and NUL.
	if err := domain.ValidateJSONBObject(trimmed); err != nil {
		return Filter{}, fmt.Errorf("%w: %w", ErrInvalidFilter, err)
	}

	// encoding/json ignores null and matches keys case-insensitively. Either could silently
	// drop or replace a criterion and widen the route, so reject both.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return Filter{}, fmt.Errorf("%w: %w", ErrInvalidFilter, err)
	}
	for name, value := range fields {
		if name != strings.ToLower(name) {
			return Filter{}, fmt.Errorf("%w: unknown field %q", ErrInvalidFilter, name)
		}
		if string(value) == "null" {
			return Filter{}, fmt.Errorf("%w: %s must not be null", ErrInvalidFilter, name)
		}
	}

	var f Filter
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Filter{}, fmt.Errorf("%w: %w", ErrInvalidFilter, err)
	}
	return f.normalize()
}

// CanonicalJSON validates f and returns its normalized JSON form, so equivalent filters
// produce identical bytes.
func (f Filter) CanonicalJSON() (json.RawMessage, error) {
	normalized, err := f.normalize()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, fmt.Errorf("marshal route filter: %w", err)
	}
	return raw, nil
}

// Matches reports whether an event with attrs satisfies every criterion in f.
func (f Filter) Matches(attrs EventAttributes) bool {
	if !matchesAny(f.Providers, attrs.Provider) ||
		!matchesAny(f.ExternalObjectIDs, attrs.ExternalObjectID) {
		return false
	}
	if len(f.EventTypes) > 0 && !slices.ContainsFunc(f.EventTypes, func(pattern string) bool {
		return matchesEventType(pattern, attrs.EventType)
	}) {
		return false
	}
	hasEntryFilter := len(f.Currencies) > 0 || len(f.Directions) > 0 || len(f.Statuses) > 0 ||
		f.MinAmountMinor != nil || f.MaxAmountMinor != nil
	return !hasEntryFilter || slices.ContainsFunc(attrs.Entries, f.matchesEntry)
}

func (f Filter) matchesEntry(e EntryAmount) bool {
	return matchesAny(f.Currencies, e.Currency) &&
		matchesAny(f.Directions, e.Direction) &&
		matchesAny(f.Statuses, e.Status) &&
		(f.MinAmountMinor == nil || e.AmountMinor >= *f.MinAmountMinor) &&
		(f.MaxAmountMinor == nil || e.AmountMinor <= *f.MaxAmountMinor)
}

func matchesAny(allowed []string, actual string) bool {
	return len(allowed) == 0 || slices.Contains(allowed, actual)
}

func matchesEventType(pattern, eventType string) bool {
	if pattern == "*" {
		return eventType != ""
	}
	// Keep the dot in the prefix so "payment.*" cannot match "payment_intent.succeeded".
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(eventType, prefix)
	}
	return eventType == pattern
}

func (f Filter) normalize() (Filter, error) {
	for _, list := range []struct {
		name   string
		values *[]string
		parse  func(string) (string, error)
	}{
		{"providers", &f.Providers, validated(domain.ValidateProviderSlug)},
		{"event_types", &f.EventTypes, validated(validateEventTypePattern)},
		{"external_object_ids", &f.ExternalObjectIDs, validated(func(v string) error {
			return domain.ValidateExternalID("external_object_id", v, true)
		})},
		{"currencies", &f.Currencies, func(v string) (string, error) {
			c, err := domain.ParseCurrency(v)
			return c.String(), err
		}},
		{"directions", &f.Directions, validated(func(v string) error { return domain.Direction(v).Validate() })},
		{"statuses", &f.Statuses, validated(func(v string) error { return domain.TransactionStatus(v).Validate() })},
	} {
		normalized, err := normalizeList(*list.values, list.parse)
		if err != nil {
			return Filter{}, fmt.Errorf("%w: %s: %w", ErrInvalidFilter, list.name, err)
		}
		*list.values = normalized
	}

	if err := validateAmount("min_amount_minor", f.MinAmountMinor); err != nil {
		return Filter{}, err
	}
	if err := validateAmount("max_amount_minor", f.MaxAmountMinor); err != nil {
		return Filter{}, err
	}
	if f.MinAmountMinor != nil && f.MaxAmountMinor != nil && *f.MinAmountMinor > *f.MaxAmountMinor {
		return Filter{}, fmt.Errorf("%w: min_amount_minor %d exceeds max_amount_minor %d",
			ErrInvalidFilter, *f.MinAmountMinor, *f.MaxAmountMinor)
	}
	if (f.MinAmountMinor != nil || f.MaxAmountMinor != nil) && len(f.Currencies) != 1 {
		return Filter{}, fmt.Errorf("%w: min_amount_minor and max_amount_minor require exactly one currency in currencies",
			ErrInvalidFilter)
	}
	return f, nil
}

func validated(validate func(string) error) func(string) (string, error) {
	return func(v string) (string, error) { return v, validate(v) }
}

// normalizeList returns a new slice so the caller's list is never reordered.
func normalizeList(values []string, parse func(string) (string, error)) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) > MaxFilterListEntries {
		return nil, fmt.Errorf("%d entries exceeds maximum %d", len(values), MaxFilterListEntries)
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		parsed, err := parse(v)
		if err != nil {
			return nil, err
		}
		out = append(out, parsed)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func validateEventTypePattern(pattern string) error {
	if pattern == "*" {
		return nil
	}
	// Any legal final segment stands in for the wildcard, so the prefix gets the same checks.
	if prefix, ok := strings.CutSuffix(pattern, ".*"); ok {
		if err := domain.EventType(prefix + ".x").Validate(); err != nil {
			return fmt.Errorf("%w: malformed wildcard %q", domain.ErrInvalidEventType, pattern)
		}
		return nil
	}
	return domain.EventType(pattern).Validate()
}

func validateAmount(field string, amount *int64) error {
	if amount != nil && (*amount < 0 || *amount > domain.MaxSafeAmountMinor) {
		return fmt.Errorf("%w: %s %d must be between 0 and %d",
			ErrInvalidFilter, field, *amount, domain.MaxSafeAmountMinor)
	}
	return nil
}
