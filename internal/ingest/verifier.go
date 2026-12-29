// Package ingest implements raw-body webhook signature verification, source caching
// and single-transaction zero-drop ingestion into PostgreSQL and River.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/adapter/stripe"
	"github.com/living-metal/bronze/internal/domain"
)

const (
	// ProviderStripe is the built-in Stripe webhook provider identifier.
	ProviderStripe = adapter.ProviderStripe
	// ProviderCustomHMAC is the built-in generic custom HMAC provider identifier.
	ProviderCustomHMAC = adapter.ProviderCustomHMAC

	// MaxExternalEventIDLength bounds external_event_id length safely below
	// PostgreSQL B-tree primary-key index row size limits (~2704 bytes).
	MaxExternalEventIDLength = domain.MaxExternalIDLength

	maxStripeSignatureHeaderBytes = stripe.MaxSignatureHeaderBytes
	maxStripeV1Signatures         = stripe.MaxV1Signatures
	maxScrubbedHeaderValueBytes   = 1024
	maxContentTypeBytes           = 256
	maxJSONDepth                  = 64
	defaultReplayWindow           = 5 * time.Minute
)

var (
	// ErrInvalidSignature indicates missing, malformed or mismatched cryptographic signature.
	ErrInvalidSignature = adapter.ErrInvalidSignature
	// ErrTimestampExpired indicates a cryptographically valid webhook outside its replay window.
	ErrTimestampExpired = adapter.ErrTimestampExpired
	// ErrInvalidPayload indicates malformed JSON, invalid UTF-8, ambiguous keys or missing event ID.
	ErrInvalidPayload = adapter.ErrInvalidPayload
	// ErrUnsupportedProvider indicates an unrecognized source provider configuration.
	ErrUnsupportedProvider = errors.New("unsupported webhook provider")
)

// VerifySignature verifies an inbound webhook with the built-in adapter for provider,
// using the same path as Service.Ingest.
func VerifySignature(
	provider string,
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	sourceConfig []byte,
	now time.Time,
) error {
	a, err := builtinAdapter(provider)
	if err != nil {
		return err
	}
	return verifyWithAdapter(context.Background(), a, adapter.VerifyInput{
		Headers:         headers,
		RawBody:         rawBody,
		PrimarySecret:   primarySecret,
		SecondarySecret: secondarySecret,
		ReplayWindow:    replayWindow,
		SourceConfig:    sourceConfig,
		Now:             now,
	})
}

func builtinAdapter(provider string) (adapter.ProviderAdapter, error) {
	reg, err := NewBuiltinRegistry()
	if err != nil {
		return nil, err
	}
	return resolveAdapter(reg, provider)
}

func resolveAdapter(reg *adapter.Registry, provider string) (adapter.ProviderAdapter, error) {
	a, err := reg.Get(provider)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedProvider, err)
	}
	return a, nil
}

func verifyWithAdapter(ctx context.Context, a adapter.ProviderAdapter, input adapter.VerifyInput) error {
	if len(input.PrimarySecret) == 0 {
		return ErrInvalidSignature
	}
	if input.ReplayWindow <= 0 {
		input.ReplayWindow = defaultReplayWindow
	}
	err := a.VerifySignature(ctx, input)
	if errors.Is(err, adapter.ErrInvalidSourceConfig) {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	return err
}

// ComputeStripeSignatureHeader generates a valid Stripe-Signature header value
// for tests and CLI simulation tooling.
func ComputeStripeSignatureHeader(secret []byte, timestamp time.Time, rawBody []byte) string {
	return stripe.ComputeSignatureHeader(secret, timestamp, rawBody)
}

// ComputeCustomHMACSignature generates a hex-encoded timestamped HMAC-SHA256
// signature (`sha256=<hex>`) for tests and CLI simulation tooling.
func ComputeCustomHMACSignature(secret []byte, rawTimestamp string, rawBody []byte) string {
	return customhmac.ComputeDefaultSignature(secret, rawTimestamp, rawBody)
}

// EventMetadata holds safe metadata extracted from an authenticated webhook body.
type EventMetadata struct {
	ExternalEventID   string
	ProviderEventType string
}

// ExtractEventMetadata reads event identity with the built-in adapter for provider,
// using the same path as Service.Ingest.
func ExtractEventMetadata(provider string, headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	a, err := builtinAdapter(provider)
	if err != nil {
		return EventMetadata{}, err
	}
	return extractWithAdapter(context.Background(), a, headers, rawBody, sourceConfig)
}

// extractWithAdapter reads event identity from a verified body. It applies the same strict
// JSON rules to every provider and validates adapter output, because registered adapters
// are not trusted to bound their identifiers.
func extractWithAdapter(ctx context.Context, a adapter.ProviderAdapter, headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	trimmed, err := validateJSONEnvelope(rawBody)
	if err != nil {
		return EventMetadata{}, fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}
	// customhmac.Adapter makes these checks while decoding, so only other adapters need the scan.
	if _, strict := a.(customhmac.Adapter); !strict {
		if docErr := validateStrictJSONDocument(trimmed); docErr != nil {
			return EventMetadata{}, fmt.Errorf("%w: %w", ErrInvalidPayload, docErr)
		}
	}

	eventID, err := a.ExtractEventID(ctx, adapter.ExtractInput{
		Headers:      headers,
		RawBody:      rawBody,
		SourceConfig: sourceConfig,
	})
	if err != nil {
		return EventMetadata{}, extractionError("extract event id", err)
	}
	class, err := a.ClassifyEvent(ctx, adapter.ClassifyInput{
		Headers:      headers,
		RawBody:      rawBody,
		SourceConfig: sourceConfig,
	})
	if a.Provider() == ProviderStripe && errors.Is(err, ErrInvalidPayload) {
		// A bad data.object must not drop an authenticated event: store it, normalization reports it.
		var env struct{ Type string }
		err = json.Unmarshal(trimmed, &env)
		class.ProviderEventType = env.Type
	}
	if err != nil {
		return EventMetadata{}, extractionError("classify event", err)
	}

	meta := EventMetadata{ExternalEventID: eventID, ProviderEventType: class.ProviderEventType}
	if err := validateEventMetadata(meta); err != nil {
		return EventMetadata{}, err
	}
	return meta, nil
}

func extractionError(op string, err error) error {
	if errors.Is(err, adapter.ErrInvalidSourceConfig) {
		return fmt.Errorf("%w: %s: %w", ErrInvalidPayload, op, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func validateEventMetadata(meta EventMetadata) error {
	if err := domain.ValidateExternalID("external_event_id", meta.ExternalEventID, true); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}
	if err := domain.ValidateExternalID("provider_event_type", meta.ProviderEventType, false); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}
	return nil
}

// validateJSONEnvelope returns rawBody without surrounding whitespace after checking it is
// UTF-8, starts a JSON object and has well-formed Unicode escapes.
func validateJSONEnvelope(rawBody []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return nil, errors.New("empty body")
	}
	if !utf8.Valid(trimmed) {
		return nil, errors.New("valid UTF-8 required")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("valid JSON object required")
	}
	if err := validateJSONUnicodeEscapes(trimmed); err != nil {
		return nil, err
	}
	return trimmed, nil
}

// validateStrictJSONDocument checks duplicate keys at every nesting depth, bounds
// nesting depth and rejects trailing tokens.
func validateStrictJSONDocument(trimmed []byte) error {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := validateStrictJSONValue(dec, 0); err != nil {
		return err
	}
	if _, eofErr := dec.Token(); !errors.Is(eofErr, io.EOF) {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func validateStrictJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting depth exceeds maximum allowed")
	}
	tok, err := dec.Token()
	if err != nil {
		return errors.New("invalid JSON value")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{}, 4)
		for dec.More() {
			keyTok, keyErr := dec.Token()
			if keyErr != nil {
				return errors.New("invalid nested JSON object key")
			}
			key, isStr := keyTok.(string)
			if !isStr {
				return errors.New("expected nested JSON string key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate nested JSON key %q", key)
			}
			seen[key] = struct{}{}
			if valErr := validateStrictJSONValue(dec, depth+1); valErr != nil {
				return valErr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil {
			return errors.New("unterminated nested JSON object")
		}
		if endDelim, isDelim := endTok.(json.Delim); !isDelim || endDelim != '}' {
			return errors.New("expected closing brace for nested JSON object")
		}
		return nil
	case '[':
		for dec.More() {
			if valErr := validateStrictJSONValue(dec, depth+1); valErr != nil {
				return valErr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil {
			return errors.New("unterminated nested JSON array")
		}
		if endDelim, isDelim := endTok.(json.Delim); !isDelim || endDelim != ']' {
			return errors.New("expected closing bracket for nested JSON array")
		}
		return nil
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

// validateJSONUnicodeEscapes rejects malformed \uXXXX escapes and unpaired UTF-16
// surrogate halves that Go's encoding/json would otherwise silently rewrite to U+FFFD.
func validateJSONUnicodeEscapes(raw []byte) error {
	if !bytes.Contains(raw, []byte(`\u`)) {
		return nil
	}

	inString := false
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if !inString {
			if b == '"' {
				inString = true
			}
			continue
		}
		if b == '"' {
			inString = false
			continue
		}
		if b != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return errors.New("unterminated JSON escape sequence")
		}
		if raw[i+1] != 'u' {
			i++
			continue
		}
		if i+6 > len(raw) {
			return errors.New("truncated unicode escape sequence")
		}
		codeUnit, ok := parseHex4(raw[i+2 : i+6])
		if !ok {
			return errors.New("invalid unicode escape sequence")
		}
		if codeUnit >= 0xDC00 && codeUnit <= 0xDFFF {
			return errors.New("unpaired low UTF-16 surrogate escape")
		}
		if codeUnit >= 0xD800 && codeUnit <= 0xDBFF {
			if i+12 > len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
				return errors.New("unpaired high UTF-16 surrogate escape")
			}
			lowUnit, lowOK := parseHex4(raw[i+8 : i+12])
			if !lowOK || lowUnit < 0xDC00 || lowUnit > 0xDFFF {
				return errors.New("invalid UTF-16 surrogate pair")
			}
			i += 11
			continue
		}
		i += 5
	}
	return nil
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var out uint16
	for _, c := range b {
		out <<= 4
		switch {
		case c >= '0' && c <= '9':
			out |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			out |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			out |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return out, true
}

func isSafePostgresText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cutoff := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cutoff = i
	}
	return s[:cutoff]
}

// SanitizeContentType ensures raw_events.content_type is valid UTF-8, free of
// NUL/control bytes and bounded in length.
func SanitizeContentType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !isSafePostgresText(s) {
		return "application/json"
	}
	return truncateUTF8(s, maxContentTypeBytes)
}

var allowedHeaderKeys = []string{
	"Content-Type",
	"User-Agent",
	"X-Webhook-Timestamp",
	"Stripe-Webhook-Id",
}

// ScrubHeaders serializes only explicitly allowlisted non-secret request headers
// as a JSON object for audit storage in raw_events.headers, rejecting invalid UTF-8/NUL
// values and capping per-header size.
func ScrubHeaders(headers http.Header) ([]byte, error) {
	scrubbed := make(map[string]string, len(allowedHeaderKeys))
	for _, key := range allowedHeaderKeys {
		val := strings.TrimSpace(headers.Get(key))
		if val == "" || !isSafePostgresText(val) {
			continue
		}
		scrubbed[strings.ToLower(key)] = truncateUTF8(val, maxScrubbedHeaderValueBytes)
	}
	encoded, err := json.Marshal(scrubbed)
	if err != nil {
		return nil, fmt.Errorf("marshal scrubbed headers: %w", err)
	}
	return encoded, nil
}
