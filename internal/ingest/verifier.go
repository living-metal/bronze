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
	defaultReplayWindow           = 5 * time.Minute

	defaultCustomSignatureHeader = "X-Webhook-Signature"
	defaultCustomTimestampHeader = "X-Webhook-Timestamp"
	defaultCustomEventIDHeader   = "X-Webhook-Event-Id"
	defaultCustomEventTypeHeader = "X-Webhook-Event-Type"
)

var (
	// ErrInvalidSignature indicates missing, malformed or mismatched cryptographic signature.
	ErrInvalidSignature = errors.New("invalid webhook signature")
	// ErrTimestampExpired indicates a cryptographically valid webhook outside its replay window.
	ErrTimestampExpired = errors.New("webhook timestamp outside replay window")
	// ErrInvalidPayload indicates malformed JSON, invalid UTF-8 or missing event ID.
	ErrInvalidPayload = errors.New("invalid webhook payload")
	// ErrUnsupportedProvider indicates an unrecognized source provider configuration.
	ErrUnsupportedProvider = errors.New("unsupported webhook provider")
)

// CustomHMACConfig holds non-secret header configuration stored in sources.config
// for custom_hmac sources.
type CustomHMACConfig struct {
	SignatureHeader string `json:"signature_header"`
	TimestampHeader string `json:"timestamp_header"`
	EventIDHeader   string `json:"event_id_header"`
	EventTypeHeader string `json:"event_type_header"`
}

// ParseCustomHMACConfig decodes sources.config JSON with safe defaults.
func ParseCustomHMACConfig(raw []byte) (CustomHMACConfig, error) {
	cfg := CustomHMACConfig{
		SignatureHeader: defaultCustomSignatureHeader,
		TimestampHeader: defaultCustomTimestampHeader,
		EventIDHeader:   defaultCustomEventIDHeader,
		EventTypeHeader: defaultCustomEventTypeHeader,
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
	if s := strings.TrimSpace(parsed.EventIDHeader); s != "" {
		cfg.EventIDHeader = s
	}
	if s := strings.TrimSpace(parsed.EventTypeHeader); s != "" {
		cfg.EventTypeHeader = s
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
		cfg, err := ParseCustomHMACConfig(sourceConfig)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
		}
		return verifyCustomHMACSignature(cfg, headers, rawBody, primarySecret, secondarySecret, replayWindow, now)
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

// EventMetadata holds safe metadata extracted from an inbound webhook.
type EventMetadata struct {
	ExternalEventID   string
	ProviderEventType string
}

type eventEnvelope struct {
	ID   json.RawMessage `json:"id"`
	Type json.RawMessage `json:"type"`
}

// ExtractEventMetadata validates the full JSON object payload, extracts
// external_event_id and provider_event_type using provider-specific rules and
// enforces UTF-8/NUL safety and MaxExternalEventIDLength.
func ExtractEventMetadata(provider string, headers http.Header, rawBody, sourceConfig []byte) (EventMetadata, error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return EventMetadata{}, fmt.Errorf("%w: empty body", ErrInvalidPayload)
	}
	if !utf8.Valid(trimmed) {
		return EventMetadata{}, fmt.Errorf("%w: valid UTF-8 required", ErrInvalidPayload)
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return EventMetadata{}, fmt.Errorf("%w: valid JSON object required", ErrInvalidPayload)
	}

	var env eventEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return EventMetadata{}, fmt.Errorf("%w: invalid JSON body", ErrInvalidPayload)
	}

	var meta EventMetadata
	switch provider {
	case ProviderStripe:
		idStr, idErr := decodeStrictStringField(env.ID)
		if idErr != nil {
			return EventMetadata{}, fmt.Errorf("%w: invalid Stripe event id", ErrInvalidPayload)
		}
		typeStr, typeErr := decodeStrictStringField(env.Type)
		if typeErr != nil {
			return EventMetadata{}, fmt.Errorf("%w: invalid Stripe event type", ErrInvalidPayload)
		}
		meta.ExternalEventID = idStr
		meta.ProviderEventType = typeStr
	case ProviderCustomHMAC:
		cfg, err := ParseCustomHMACConfig(sourceConfig)
		if err != nil {
			return EventMetadata{}, fmt.Errorf("%w: %w", ErrInvalidPayload, err)
		}
		if hdrID := strings.TrimSpace(headers.Get(cfg.EventIDHeader)); hdrID != "" {
			meta.ExternalEventID = hdrID
		} else {
			idStr, idErr := decodeFlexibleIDField(env.ID)
			if idErr != nil {
				return EventMetadata{}, fmt.Errorf("%w: invalid event id", ErrInvalidPayload)
			}
			meta.ExternalEventID = idStr
		}
		if hdrType := strings.TrimSpace(headers.Get(cfg.EventTypeHeader)); hdrType != "" {
			meta.ProviderEventType = hdrType
		} else {
			typeStr, typeErr := decodeStrictStringField(env.Type)
			if typeErr != nil {
				return EventMetadata{}, fmt.Errorf("%w: invalid event type", ErrInvalidPayload)
			}
			meta.ProviderEventType = typeStr
		}
	default:
		return EventMetadata{}, fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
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
		if !isSafePostgresText(meta.ProviderEventType) {
			return EventMetadata{}, fmt.Errorf("%w: event type contains invalid UTF-8 or control characters", ErrInvalidPayload)
		}
		meta.ProviderEventType = truncateUTF8(meta.ProviderEventType, MaxExternalEventIDLength)
	}

	return meta, nil
}

func decodeStrictStringField(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if trimmed[0] != '"' {
		return "", errors.New("expected JSON string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	if strings.TrimSpace(s) != s {
		return "", errors.New("unexpected leading or trailing whitespace")
	}
	return s, nil
}

// decodeFlexibleIDField accepts JSON strings or exact integer json.Number tokens
// (preserving >2^53 precision without float64 coercion) for custom_hmac sources.
func decodeFlexibleIDField(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if trimmed[0] == '"' {
		return decodeStrictStringField(trimmed)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var num json.Number
	if err := dec.Decode(&num); err != nil {
		return "", errors.New("expected JSON string or integer")
	}
	s := num.String()
	if strings.ContainsAny(s, ".eE") {
		return "", errors.New("non-integer numeric id is not allowed")
	}
	return s, nil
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
	"X-Webhook-Event-Id",
	"X-Webhook-Event-Type",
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
