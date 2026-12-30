package delivery

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
)

// Canonical headers on every outbound delivery request.
const (
	HeaderSignature      = "X-Bronze-Signature"
	HeaderTimestamp      = "X-Bronze-Timestamp"
	HeaderDeliveryID     = "X-Bronze-Delivery-Id"
	HeaderIdempotencyKey = "X-Bronze-Idempotency-Key"
)

const signatureVersionPrefix = "v1="

// SignOutbound signs `<unix_seconds>.<body>` with HMAC-SHA-256 and returns the
// signature and timestamp header values. During secret rotation a non-empty
// secondarySecret adds a second v1 entry so receivers can verify with either secret.
func SignOutbound(body []byte, timestamp time.Time, primarySecret, secondarySecret []byte) (signatureHeader, timestampHeader string, err error) {
	if len(primarySecret) == 0 {
		return "", "", errors.New("primary signing secret must not be empty")
	}
	timestampHeader = strconv.FormatInt(timestamp.Unix(), 10)
	signatureHeader = signatureVersionPrefix + hex.EncodeToString(outboundMAC(primarySecret, timestampHeader, body))
	if len(secondarySecret) > 0 {
		signatureHeader += "," + signatureVersionPrefix + hex.EncodeToString(outboundMAC(secondarySecret, timestampHeader, body))
	}
	return signatureHeader, timestampHeader, nil
}

// ApplyOutboundHeaders signs body and sets the canonical Bronze headers on h.
// It leaves h unchanged when it returns an error.
func ApplyOutboundHeaders(h http.Header, deliveryID uuid.UUID, idempotencyKey string, timestamp time.Time, body, primarySecret, secondarySecret []byte) error {
	if idempotencyKey == "" {
		return errors.New("idempotency key must not be empty")
	}
	signature, ts, err := SignOutbound(body, timestamp, primarySecret, secondarySecret)
	if err != nil {
		return err
	}
	h.Set(HeaderSignature, signature)
	h.Set(HeaderTimestamp, ts)
	h.Set(HeaderDeliveryID, deliveryID.String())
	h.Set(HeaderIdempotencyKey, idempotencyKey)
	return nil
}

// VerifyOutboundSignature checks a delivery the way a receiver should. It verifies the
// signature before the replay window so forged requests cannot probe the window.
// It returns adapter.ErrInvalidSignature or adapter.ErrTimestampExpired.
func VerifyOutboundSignature(headers http.Header, body, secret []byte, maxAge time.Duration, now time.Time) error {
	signatures := headers.Values(HeaderSignature)
	timestamps := headers.Values(HeaderTimestamp)
	if len(secret) == 0 || len(signatures) != 1 || len(timestamps) != 1 {
		return adapter.ErrInvalidSignature
	}
	unixSec, err := strconv.ParseInt(timestamps[0], 10, 64)
	if err != nil {
		return adapter.ErrInvalidSignature
	}

	expected := outboundMAC(secret, timestamps[0], body)
	matched := false
	for part := range strings.SplitSeq(signatures[0], ",") {
		encoded, ok := strings.CutPrefix(strings.TrimSpace(part), signatureVersionPrefix)
		if !ok {
			continue
		}
		candidate, decodeErr := hex.DecodeString(encoded)
		if decodeErr == nil && subtle.ConstantTimeCompare(expected, candidate) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		return adapter.ErrInvalidSignature
	}

	ts := time.Unix(unixSec, 0)
	if ts.Before(now.Add(-maxAge)) || ts.After(now.Add(maxAge)) {
		return adapter.ErrTimestampExpired
	}
	return nil
}

func outboundMAC(secret []byte, timestamp string, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	return mac.Sum(nil)
}
