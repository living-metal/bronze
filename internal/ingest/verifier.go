// Package ingest implements raw-body webhook signature verification, source caching
// and single-transaction zero-drop ingestion into PostgreSQL and River.
package ingest

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ProviderStripe is the built-in Stripe webhook provider identifier.
	ProviderStripe = "stripe"
	// ProviderCustomHMAC is the built-in generic custom HMAC provider identifier.
	ProviderCustomHMAC = "custom_hmac"

	// MaxExternalEventIDLength bounds external_event_id length safely below
	// PostgreSQL B-tree primary-key index row size limits (~2704 bytes).
	MaxExternalEventIDLength = 256

	maxStripeSignatureHeaderBytes = 4096
	maxStripeV1Signatures         = 16
	maxCustomSignatureHeaderBytes = 256
	maxCustomTimestampHeaderBytes = 64
	maxScrubbedHeaderValueBytes   = 1024
	maxContentTypeBytes           = 256
	maxJSONDepth                  = 64
	defaultReplayWindow           = 5 * time.Minute

	defaultCustomSignatureHeader = "X-Webhook-Signature"
	defaultCustomTimestampHeader = "X-Webhook-Timestamp"
)

var (
	// ErrInvalidSignature indicates missing, malformed or mismatched cryptographic signature.
	ErrInvalidSignature = errors.New("invalid webhook signature")
	// ErrTimestampExpired indicates a cryptographically valid webhook outside its replay window.
	ErrTimestampExpired = errors.New("webhook timestamp outside replay window")
	// ErrInvalidPayload indicates malformed JSON, invalid UTF-8, ambiguous keys or missing event ID.
	ErrInvalidPayload = errors.New("invalid webhook payload")
	// ErrUnsupportedProvider indicates an unrecognized source provider configuration.
	ErrUnsupportedProvider = errors.New("unsupported webhook provider")
)

// CustomHMACConfig holds non-secret header configuration stored in sources.config
// for custom_hmac sources. Event identity fields are always read from the
// cryptographically authenticated JSON body, never from unsigned headers.
type CustomHMACConfig struct {
	SignatureHeader string `json:"signature_header"`
	TimestampHeader string `json:"timestamp_header"`
}

// ParseCustomHMACConfig decodes sources.config JSON with safe defaults.
func ParseCustomHMACConfig(raw []byte) (CustomHMACConfig, error) {
	cfg := CustomHMACConfig{
		SignatureHeader: defaultCustomSignatureHeader,
		TimestampHeader: defaultCustomTimestampHeader,
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return cfg, nil
	}
	var parsed CustomHMACConfig
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return CustomHMACConfig{}, fmt.Errorf("parse custom_hmac config: %w", err)
	}
	if s := strings.TrimSpace(parsed.SignatureHeader); s != "" {
		cfg.SignatureHeader = s
	}
	if s := strings.TrimSpace(parsed.TimestampHeader); s != "" {
		cfg.TimestampHeader = s
	}
	return cfg, nil
}

// VerifySignature verifies an inbound webhook's cryptographic signature and replay window
// against exact wire bytes using constant-time equality across primary and optional secondary secrets.
// Cryptographic HMAC validation runs before replay-window validation so unauthenticated callers
// cannot probe per-source replay windows with forged signatures.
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
	var customCfg CustomHMACConfig
	if provider == ProviderCustomHMAC {
		var err error
		customCfg, err = ParseCustomHMACConfig(sourceConfig)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
		}
	}
	return VerifySignatureWithConfig(provider, headers, rawBody, primarySecret, secondarySecret, replayWindow, customCfg, now)
}

// VerifySignatureWithConfig verifies an inbound webhook signature using a pre-parsed
// CustomHMACConfig to avoid repeated JSON unmarshaling on the hot ingestion path.
func VerifySignatureWithConfig(
	provider string,
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	customCfg CustomHMACConfig,
	now time.Time,
) error {
	if len(primarySecret) == 0 {
		return ErrInvalidSignature
	}
	if replayWindow <= 0 {
		replayWindow = defaultReplayWindow
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	switch provider {
	case ProviderStripe:
		return verifyStripeSignature(headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
	case ProviderCustomHMAC:
		if strings.TrimSpace(customCfg.SignatureHeader) == "" {
			customCfg.SignatureHeader = defaultCustomSignatureHeader
		}
		if strings.TrimSpace(customCfg.TimestampHeader) == "" {
			customCfg.TimestampHeader = defaultCustomTimestampHeader
		}
		return verifyCustomHMACSignature(customCfg, headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}
}

func verifyStripeSignature(
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	now time.Time,
) error {
	vals := headers.Values("Stripe-Signature")
	if len(vals) != 1 {
		return ErrInvalidSignature
	}
	sigHeader := strings.TrimSpace(vals[0])
	if sigHeader == "" || len(sigHeader) > maxStripeSignatureHeaderBytes {
		return ErrInvalidSignature
	}

	var (
		seenTS bool
		tsStr  string
		v1Sigs [][]byte
	)
	for part := range strings.SplitSeq(sigHeader, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if seenTS {
				return ErrInvalidSignature
			}
			seenTS = true
			tsStr = v
		case "v1":
			if len(v1Sigs) >= maxStripeV1Signatures {
				return ErrInvalidSignature
			}
			decoded, err := hex.DecodeString(v)
			if err != nil || len(decoded) != sha256.Size {
				continue
			}
			v1Sigs = append(v1Sigs, decoded)
		}
	}

	if tsStr == "" || len(v1Sigs) == 0 {
		return ErrInvalidSignature
	}

	unixSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || unixSec <= 0 {
		return ErrInvalidSignature
	}

	if !matchAnySecretHMAC(tsStr, rawBody, v1Sigs, primarySecret, secondarySecret) {
		return ErrInvalidSignature
	}

	ts := time.Unix(unixSec, 0)
	if ts.Before(now.Add(-replayWindow)) || ts.After(now.Add(replayWindow)) {
		return ErrTimestampExpired
	}
	return nil
}

func verifyCustomHMACSignature(
	cfg CustomHMACConfig,
	headers http.Header,
	rawBody []byte,
	primarySecret []byte,
	secondarySecret []byte,
	replayWindow time.Duration,
	now time.Time,
) error {
	sigVals := headers.Values(cfg.SignatureHeader)
	tsVals := headers.Values(cfg.TimestampHeader)
	if len(sigVals) != 1 || len(tsVals) != 1 {
		return ErrInvalidSignature
	}

	rawSig := strings.TrimSpace(sigVals[0])
	rawTS := strings.TrimSpace(tsVals[0])
	if rawSig == "" || rawTS == "" || len(rawSig) > maxCustomSignatureHeaderBytes || len(rawTS) > maxCustomTimestampHeaderBytes {
		return ErrInvalidSignature
	}

	if len(rawSig) > len("sha256=") && strings.EqualFold(rawSig[:len("sha256=")], "sha256=") {
		rawSig = rawSig[len("sha256="):]
	}
	decodedSig, err := hex.DecodeString(rawSig)
	if err != nil || len(decodedSig) != sha256.Size {
		return ErrInvalidSignature
	}

	parsedTS, ok := parseFlexibleTimestamp(rawTS)
	if !ok {
		return ErrInvalidSignature
	}

	if !matchAnySecretHMAC(rawTS, rawBody, [][]byte{decodedSig}, primarySecret, secondarySecret) {
		return ErrInvalidSignature
	}

	if parsedTS.Before(now.Add(-replayWindow)) || parsedTS.After(now.Add(replayWindow)) {
		return ErrTimestampExpired
	}
	return nil
}

func parseFlexibleTimestamp(raw string) (time.Time, bool) {
	if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if unixSec <= 0 {
			return time.Time{}, false
		}
		return time.Unix(unixSec, 0).UTC(), true
	}
	if ts, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return ts.UTC(), true
	}
	return time.Time{}, false
}

func matchAnySecretHMAC(timestamp string, rawBody []byte, candidates [][]byte, primarySecret, secondarySecret []byte) bool {
	primaryExpected := computeTimestampedHMAC(primarySecret, timestamp, rawBody)
	for _, candidate := range candidates {
		if subtle.ConstantTimeCompare(primaryExpected, candidate) == 1 {
			return true
		}
	}
	if len(secondarySecret) > 0 {
		secondaryExpected := computeTimestampedHMAC(secondarySecret, timestamp, rawBody)
		for _, candidate := range candidates {
			if subtle.ConstantTimeCompare(secondaryExpected, candidate) == 1 {
				return true
			}
		}
	}
	return false
}

func computeTimestampedHMAC(secret []byte, timestamp string, rawBody []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}

// ComputeStripeSignatureHeader generates a valid Stripe-Signature header value
// for tests and CLI simulation tooling.
func ComputeStripeSignatureHeader(secret []byte, timestamp time.Time, rawBody []byte) string {
	tsStr := strconv.FormatInt(timestamp.Unix(), 10)
	mac := computeTimestampedHMAC(secret, tsStr, rawBody)
	return fmt.Sprintf("t=%s,v1=%s", tsStr, hex.EncodeToString(mac))
}

// ComputeCustomHMACSignature generates a hex-encoded timestamped HMAC-SHA256
// signature (`sha256=<hex>`) for tests and CLI simulation tooling.
func ComputeCustomHMACSignature(secret []byte, rawTimestamp string, rawBody []byte) string {
	mac := computeTimestampedHMAC(secret, rawTimestamp, rawBody)
	return "sha256=" + hex.EncodeToString(mac)
}

// EventMetadata holds safe metadata extracted from an authenticated webhook body.
type EventMetadata struct {
	ExternalEventID   string
	ProviderEventType string
}

// ExtractEventMetadata performs single-pass strict JSON object decoding across
// the entire payload (including nested objects and arrays), rejects duplicate keys
// at every depth, case-variant top-level identity keys (e.g. "ID" or "TYPE"),
// overlong event types and malformed Unicode escapes, then extracts external_event_id
// and provider_event_type strictly from the authenticated JSON body.
func ExtractEventMetadata(provider string, _ http.Header, rawBody, _ []byte) (EventMetadata, error) {
	if provider != ProviderStripe && provider != ProviderCustomHMAC {
		return EventMetadata{}, fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}

	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return EventMetadata{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}
	if !utf8.Valid(trimmed) {
		return EventMetadata{}, fmt.Errorf("%w: valid UTF-8 required", ErrInvalidPayload)
	}
	if trimmed[0] != '{' {
		return EventMetadata{}, fmt.Errorf("%w: valid JSON object required", ErrInvalidPayload)
	}
	if err := validateJSONUnicodeEscapes(trimmed); err != nil {
		return EventMetadata{}, fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}

	meta, err := parseStrictEventPayload(provider, trimmed)
	if err != nil {
		return EventMetadata{}, fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}

	if meta.ExternalEventID == "" {
		return EventMetadata{}, fmt.Errorf("%w: missing external event id", ErrInvalidPayload)
	}
	if len(meta.ExternalEventID) > MaxExternalEventIDLength {
		return EventMetadata{}, fmt.Errorf("%w: external event id exceeds %d bytes", ErrInvalidPayload, MaxExternalEventIDLength)
	}
	if !isSafePostgresText(meta.ExternalEventID) {
		return EventMetadata{}, fmt.Errorf("%w: external event id contains invalid UTF-8 or control characters", ErrInvalidPayload)
	}

	if meta.ProviderEventType != "" {
		if len(meta.ProviderEventType) > MaxExternalEventIDLength {
			return EventMetadata{}, fmt.Errorf("%w: event type exceeds %d bytes", ErrInvalidPayload, MaxExternalEventIDLength)
		}
		if !isSafePostgresText(meta.ProviderEventType) {
			return EventMetadata{}, fmt.Errorf("%w: event type contains invalid UTF-8 or control characters", ErrInvalidPayload)
		}
	}

	return meta, nil
}

// parseStrictEventPayload streams the entire JSON document in a single decoder pass,
// rejecting duplicate keys at both top-level and nested objects, rejecting case-variant
// aliases of "id" or "type" at top-level, bounding nesting depth and rejecting trailing tokens.
func parseStrictEventPayload(provider string, trimmed []byte) (EventMetadata, error) {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return EventMetadata{}, errors.New("invalid JSON body")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return EventMetadata{}, errors.New("valid JSON object required")
	}

	var meta EventMetadata
	seenKeys := make(map[string]struct{}, 8)
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return EventMetadata{}, errors.New("invalid JSON object key")
		}
		key, isStr := keyTok.(string)
		if !isStr {
			return EventMetadata{}, errors.New("expected JSON string key")
		}
		if _, dup := seenKeys[key]; dup {
			return EventMetadata{}, fmt.Errorf("duplicate JSON key %q", key)
		}
		seenKeys[key] = struct{}{}

		if strings.EqualFold(key, "id") && key != "id" {
			return EventMetadata{}, fmt.Errorf("ambiguous case-variant identity key %q", key)
		}
		if strings.EqualFold(key, "type") && key != "type" {
			return EventMetadata{}, fmt.Errorf("ambiguous case-variant event type key %q", key)
		}

		switch key {
		case "id":
			idTok, tokErr := dec.Token()
			if tokErr != nil {
				return EventMetadata{}, errors.New("invalid event id value")
			}
			idStr, idErr := decodeIdentityToken(provider, idTok)
			if idErr != nil {
				return EventMetadata{}, idErr
			}
			meta.ExternalEventID = idStr
		case "type":
			typeTok, tokErr := dec.Token()
			if tokErr != nil {
				return EventMetadata{}, errors.New("invalid event type value")
			}
			typeStr, typeErr := decodeStrictStringToken(typeTok)
			if typeErr != nil {
				return EventMetadata{}, fmt.Errorf("invalid event type: %w", typeErr)
			}
			meta.ProviderEventType = typeStr
		default:
			if valErr := validateStrictJSONValue(dec, 1); valErr != nil {
				return EventMetadata{}, valErr
			}
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return EventMetadata{}, errors.New("invalid JSON closing token")
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return EventMetadata{}, errors.New("expected closing JSON brace")
	}
	if _, eofErr := dec.Token(); !errors.Is(eofErr, io.EOF) {
		return EventMetadata{}, errors.New("unexpected trailing JSON content")
	}

	return meta, nil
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

func decodeIdentityToken(provider string, tok any) (string, error) {
	if provider == ProviderStripe {
		s, err := decodeStrictStringToken(tok)
		if err != nil {
			return "", fmt.Errorf("invalid Stripe event id: %w", err)
		}
		return s, nil
	}
	if tok == nil {
		return "", nil
	}
	switch v := tok.(type) {
	case string:
		if strings.TrimSpace(v) != v {
			return "", errors.New("unexpected leading or trailing whitespace in event id")
		}
		return v, nil
	case json.Number:
		s := v.String()
		if strings.ContainsAny(s, ".eE") {
			return "", errors.New("non-integer numeric id is not allowed")
		}
		return s, nil
	default:
		return "", errors.New("expected JSON string or integer for event id")
	}
}

func decodeStrictStringToken(tok any) (string, error) {
	if tok == nil {
		return "", nil
	}
	s, ok := tok.(string)
	if !ok {
		return "", errors.New("expected JSON string")
	}
	if strings.TrimSpace(s) != s {
		return "", errors.New("unexpected leading or trailing whitespace")
	}
	return s, nil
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
