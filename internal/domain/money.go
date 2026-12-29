package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
)

// MaxSafeAmountMinor is the largest minor-unit amount (2^53 - 1) that every RFC 8259 JSON
// consumer, including those decoding numbers as IEEE 754 doubles, reads back exactly.
const MaxSafeAmountMinor int64 = 9_007_199_254_740_991

var (
	// ErrInvalidAmount indicates a monetary amount is negative where disallowed, above
	// MaxSafeAmountMinor or not an exact int64 minor unit.
	ErrInvalidAmount = errors.New("invalid monetary minor-unit amount")
	// ErrAmountOverflow indicates an int64 minor-unit arithmetic operation would overflow or underflow.
	ErrAmountOverflow = errors.New("monetary amount int64 overflow")
)

// Money represents an exact monetary value stored strictly as int64 minor currency
// units paired with a 3-letter ISO-4217 Currency code. Floating-point types are never used.
type Money struct {
	AmountMinor int64    `json:"amount_minor"`
	Currency    Currency `json:"currency"`
}

// Validate checks that Currency is a valid normalized ISO-4217 code.
func (m Money) Validate() error {
	return m.Currency.Validate()
}

// ValidateNonNegative verifies Currency and enforces 0 <= AmountMinor <= MaxSafeAmountMinor.
func (m Money) ValidateNonNegative() error {
	if err := m.Currency.Validate(); err != nil {
		return err
	}
	if m.AmountMinor < 0 {
		return fmt.Errorf("%w: negative amount %d", ErrInvalidAmount, m.AmountMinor)
	}
	if m.AmountMinor > MaxSafeAmountMinor {
		return fmt.Errorf("%w: amount %d exceeds maximum %d", ErrInvalidAmount, m.AmountMinor, MaxSafeAmountMinor)
	}
	return nil
}

// CheckedAddInt64 adds two int64 minor-unit values without silent wrap-around.
func CheckedAddInt64(a, b int64) (int64, error) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, ErrAmountOverflow
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, ErrAmountOverflow
	}
	return a + b, nil
}

// CheckedSubInt64 subtracts two int64 minor-unit values without silent wrap-around.
func CheckedSubInt64(a, b int64) (int64, error) {
	if b < 0 && a > math.MaxInt64+b {
		return 0, ErrAmountOverflow
	}
	if b > 0 && a < math.MinInt64+b {
		return 0, ErrAmountOverflow
	}
	return a - b, nil
}

// CheckedMulInt64 multiplies two int64 minor-unit values without silent wrap-around.
func CheckedMulInt64(a, b int64) (int64, error) {
	if b == 0 {
		return 0, nil
	}
	product := a * b
	// Division alone misses MinInt64 * -1, which wraps back to MinInt64.
	if product/b != a || (a == math.MinInt64 && b == -1) {
		return 0, ErrAmountOverflow
	}
	return product, nil
}

// ParseAmountMinorJSON parses a json.Number (from json.Decoder with UseNumber()) strictly
// as a canonical RFC 8259 base-10 integer int64 minor unit ("0" or optional "-" followed
// by [1-9][0-9]*). Fractional numbers, scientific notation, leading zeros, leading "+",
// "-0" and surrounding whitespace are rejected to enforce zero floating-point money.
// It accepts the full int64 range because timestamps use it too; Money.ValidateNonNegative
// enforces MaxSafeAmountMinor.
func ParseAmountMinorJSON(num json.Number) (int64, error) {
	s := num.String()
	if !isCanonicalJSONInt(s) {
		return 0, fmt.Errorf("%w: non-canonical integer representation %q", ErrInvalidAmount, s)
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidAmount, err)
	}
	return v, nil
}

func isCanonicalJSONInt(s string) bool {
	if s == "" {
		return false
	}
	if s == "0" {
		return true
	}
	start := 0
	if s[0] == '-' {
		if len(s) < 2 {
			return false
		}
		start = 1
	}
	if s[start] < '1' || s[start] > '9' {
		return false
	}
	for i := start + 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
