// Package domain defines Bronze's provider-agnostic financial domain contracts,
// exact integer minor-unit money types, ISO-4217 currency validation and monotonic
// transaction state rules.
package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidCurrency indicates a currency code is not a valid active 3-letter ISO-4217 code.
var ErrInvalidCurrency = errors.New("invalid ISO-4217 currency code")

// Currency is an uppercase 3-character ISO-4217 currency code (PostgreSQL CHAR(3)).
type Currency string

// Common ISO-4217 currency constants for convenience.
const (
	CurrencyUSD Currency = "USD"
	CurrencyEUR Currency = "EUR"
	CurrencyGBP Currency = "GBP"
	CurrencyJPY Currency = "JPY"
)

// iso4217Currencies is the set of active circulating ISO-4217 3-letter alphabetic currency codes.
//
// Non-circulating fund, unit-of-account, precious-metal and test codes (e.g. CLF, UYW,
// XDR, XAU, XXX, XTS) are intentionally excluded. Transitional codes (ANG, BGN) remain
// supported for backwards compatibility with legacy provider payloads.
var iso4217Currencies = map[string]struct{}{
	"AED": {}, "AFN": {}, "ALL": {}, "AMD": {}, "ANG": {}, "AOA": {}, "ARS": {}, "AUD": {},
	"AWG": {}, "AZN": {}, "BAM": {}, "BBD": {}, "BDT": {}, "BGN": {}, "BHD": {}, "BIF": {},
	"BMD": {}, "BND": {}, "BOB": {}, "BRL": {}, "BSD": {}, "BTN": {}, "BWP": {}, "BYN": {},
	"BZD": {}, "CAD": {}, "CDF": {}, "CHF": {}, "CLP": {}, "CNY": {}, "COP": {}, "CRC": {},
	"CUP": {}, "CVE": {}, "CZK": {}, "DJF": {}, "DKK": {}, "DOP": {}, "DZD": {}, "EGP": {},
	"ERN": {}, "ETB": {}, "EUR": {}, "FJD": {}, "FKP": {}, "GBP": {}, "GEL": {}, "GHS": {},
	"GIP": {}, "GMD": {}, "GNF": {}, "GTQ": {}, "GYD": {}, "HKD": {}, "HNL": {}, "HTG": {},
	"HUF": {}, "IDR": {}, "ILS": {}, "INR": {}, "IQD": {}, "IRR": {}, "ISK": {}, "JMD": {},
	"JOD": {}, "JPY": {}, "KES": {}, "KGS": {}, "KHR": {}, "KMF": {}, "KPW": {}, "KRW": {},
	"KWD": {}, "KYD": {}, "KZT": {}, "LAK": {}, "LBP": {}, "LKR": {}, "LRD": {}, "LSL": {},
	"LYD": {}, "MAD": {}, "MDL": {}, "MGA": {}, "MKD": {}, "MMK": {}, "MNT": {}, "MOP": {},
	"MRU": {}, "MUR": {}, "MVR": {}, "MWK": {}, "MXN": {}, "MYR": {}, "MZN": {}, "NAD": {},
	"NGN": {}, "NIO": {}, "NOK": {}, "NPR": {}, "NZD": {}, "OMR": {}, "PAB": {}, "PEN": {},
	"PGK": {}, "PHP": {}, "PKR": {}, "PLN": {}, "PYG": {}, "QAR": {}, "RON": {}, "RSD": {},
	"RUB": {}, "RWF": {}, "SAR": {}, "SBD": {}, "SCR": {}, "SDG": {}, "SEK": {}, "SGD": {},
	"SHP": {}, "SLE": {}, "SOS": {}, "SRD": {}, "SSP": {}, "STN": {}, "SVC": {}, "SYP": {},
	"SZL": {}, "THB": {}, "TJS": {}, "TMT": {}, "TND": {}, "TOP": {}, "TRY": {}, "TTD": {},
	"TWD": {}, "TZS": {}, "UAH": {}, "UGX": {}, "USD": {}, "UYU": {}, "UZS": {}, "VED": {},
	"VES": {}, "VND": {}, "VUV": {}, "WST": {}, "XAF": {}, "XCD": {}, "XCG": {}, "XOF": {},
	"XPF": {}, "YER": {}, "ZAR": {}, "ZMW": {}, "ZWG": {},
}

// ParseCurrency trims whitespace, uppercases raw provider input (e.g. "usd" -> "USD")
// and validates that it is a recognized 3-letter active ISO-4217 currency code.
func ParseCurrency(raw string) (Currency, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != 3 {
		return "", fmt.Errorf("%w: must be exactly 3 ASCII letters", ErrInvalidCurrency)
	}
	c := Currency(strings.ToUpper(trimmed))
	if err := c.Validate(); err != nil {
		return "", err
	}
	return c, nil
}

// Validate enforces that c is already normalized uppercase and present in the
// active ISO-4217 currency table.
func (c Currency) Validate() error {
	s := string(c)
	if len(s) != 3 {
		return fmt.Errorf("%w: %q", ErrInvalidCurrency, s)
	}
	for i := range 3 {
		if s[i] < 'A' || s[i] > 'Z' {
			return fmt.Errorf("%w: %q", ErrInvalidCurrency, s)
		}
	}
	if _, ok := iso4217Currencies[s]; !ok {
		return fmt.Errorf("%w: unrecognized code %q", ErrInvalidCurrency, s)
	}
	return nil
}

// String returns the 3-character uppercase ISO-4217 code.
func (c Currency) String() string {
	return string(c)
}

// UnmarshalJSON decodes and validates a JSON string currency code.
func (c *Currency) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: expected string", ErrInvalidCurrency)
	}
	parsed, err := ParseCurrency(raw)
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}
