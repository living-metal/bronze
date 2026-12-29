package customhmac

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/domain"
)

// nestedBody returns an object with id "evt_1" whose innermost scalar sits at depth.
func nestedBody(depth int) string {
	return `{"id":"evt_1","deep":` + strings.Repeat("[", depth-1) + "1" + strings.Repeat("]", depth-1) + "}"
}

func TestDecodeJSONObjectDocument(t *testing.T) {
	t.Parallel()

	got, err := decodeJSONObjectDocument([]byte(" \n" + `{
		"big": 9007199254740993, "exp": 1.50e2, "neg": -0,
		"t": true, "f": false, "n": null, "s": "id",
		"arr": [1, "a", null, [], {}, {"k": [false]}],
		"obj": {"k": {"k": 1}}
	}` + "\t "))
	if err != nil {
		t.Fatalf("decodeJSONObjectDocument() error = %v", err)
	}
	want := map[string]any{
		"big": json.Number("9007199254740993"), "exp": json.Number("1.50e2"), "neg": json.Number("-0"),
		"t": true, "f": false, "n": nil, "s": "id",
		"arr": []any{json.Number("1"), "a", nil, []any{}, map[string]any{}, map[string]any{"k": []any{false}}},
		"obj": map[string]any{"k": map[string]any{"k": json.Number("1")}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decodeJSONObjectDocument() = %#v, want %#v", got, want)
	}

	if _, err := decodeJSONObjectDocument([]byte(nestedBody(maxJSONDepth))); err != nil {
		t.Fatalf("depth %d error = %v, want accepted", maxJSONDepth, err)
	}

	for name, bad := range map[string]string{
		"empty":                    "",
		"whitespace only":          " \n",
		"invalid UTF-8":            "{\"a\":\"\xff\"}",
		"null root":                `null`,
		"array root":               `[{}]`,
		"depth over limit":         nestedBody(maxJSONDepth + 1),
		"object depth over limit":  strings.Repeat(`{"a":`, maxJSONDepth+1) + "1" + strings.Repeat("}", maxJSONDepth+1),
		"unterminated deep array":  `{"a":` + strings.Repeat("[", 100_000),
		"duplicate key":            `{"a":1,"a":1}`,
		"duplicate after null":     `{"a":null,"a":1}`,
		"duplicate nested key":     `{"a":{"b":{"c":1,"c":2}}}`,
		"duplicate key in array":   `{"a":[[{"b":1,"b":2}]]}`,
		"duplicate escaped key":    `{"id":1,"id":2}`,
		"trailing object":          `{} {}`,
		"trailing scalar":          `{}1`,
		"trailing brace":           `{}}`,
		"trailing comma after doc": `{},`,
		"unterminated object":      `{"a":1`,
		"unterminated array":       `{"a":[1`,
		"missing value":            `{"a":}`,
		"missing colon":            `{"a" 1}`,
		"missing comma":            `{"a":[1 2]}`,
		"trailing object comma":    `{"a":1,}`,
		"trailing array comma":     `{"a":[1,]}`,
		"mismatched delimiter":     `{"a":[1}}`,
		"non-string key":           `{1:2}`,
		"leading zero":             `{"a":01}`,
		"bare word":                `{"a":nope}`,
	} {
		if doc, err := decodeJSONObjectDocument([]byte(bad)); err == nil {
			t.Errorf("%s: decoded to %v, want error", name, doc)
		}
	}
}

func TestAdapterExtractEventID(t *testing.T) {
	t.Parallel()

	const mapped = `{"mapping":{"external_event_id":"$.meta.id"}}`
	for _, tc := range []struct {
		name, cfg, body, want string // empty want means ErrInvalidPayload
	}{
		{name: "string id", body: `{"id":"evt_1"}`, want: "evt_1"},
		{name: "zero id", body: `{"id":0}`, want: "0"},
		{name: "large integer id", body: `{"id":9007199254740993}`, want: "9007199254740993"},
		{name: "mapped id", cfg: mapped, body: `{"ID":"x","meta":{"id":"evt_1"}}`, want: "evt_1"},
		{name: "depth at limit", body: nestedBody(maxJSONDepth), want: "evt_1"},
		{name: "mapped id missing", cfg: mapped, body: `{"id":"evt_1"}`},
		{name: "mapped negative id", cfg: mapped, body: `{"meta":{"id":-1}}`},
		{name: "missing id", body: `{"type":"PING"}`},
		{name: "null id", body: `{"id":null}`},
		{name: "case variant only", body: `{"ID":"evt_1"}`},
		{name: "case variant alongside id", body: `{"id":"evt_1","ID":"evt_2"}`},
		{name: "negative zero", body: `{"id":-0}`},
		{name: "negative id", body: `{"id":-1}`},
		{name: "fractional id", body: `{"id":1.0}`},
		{name: "boolean id", body: `{"id":true}`},
		{name: "duplicate id", body: `{"id":"evt_1","id":"evt_1"}`},
		{name: "duplicate nested key", body: `{"id":"evt_1","a":[{"b":1,"b":2}]}`},
		{name: "depth over limit", body: nestedBody(maxJSONDepth + 1)},
	} {
		got, err := New().ExtractEventID(t.Context(), adapter.ExtractInput{RawBody: []byte(tc.body), SourceConfig: json.RawMessage(tc.cfg)})
		if got != tc.want || (tc.want == "") != errors.Is(err, adapter.ErrInvalidPayload) || (tc.want != "" && err != nil) {
			t.Errorf("%s: ExtractEventID() = (%q, %v), want %q", tc.name, got, err, tc.want)
		}
	}
}

func TestAdapterClassifyEventType(t *testing.T) {
	t.Parallel()

	const mapped = `{"mapping":{"event_type":"$.meta.kind"}}`
	for _, tc := range []struct {
		name, cfg, body, want string
		wantErr               bool
	}{
		{name: "type", body: `{"type":"PING"}`, want: "PING"},
		{name: "absent type", body: `{"id":"evt_1"}`},
		{name: "null type", body: `{"type":null}`},
		{name: "mapped type", cfg: mapped, body: `{"TYPE":"x","meta":{"kind":"PING"}}`, want: "PING"},
		{name: "case variant only", body: `{"TYPE":"PING"}`, wantErr: true},
		{name: "case variant alongside type", body: `{"type":"PING","TYPE":"PONG"}`, wantErr: true},
		{name: "mapped overlong type", cfg: mapped, body: `{"meta":{"kind":"` + strings.Repeat("t", domain.MaxExternalIDLength+1) + `"}}`, wantErr: true},
		{name: "duplicate nested key", body: `{"type":"PING","a":{"b":1,"b":2}}`, wantErr: true},
		{name: "depth over limit", body: nestedBody(maxJSONDepth + 1), wantErr: true},
	} {
		got, err := New().ClassifyEvent(t.Context(), adapter.ClassifyInput{RawBody: []byte(tc.body), SourceConfig: json.RawMessage(tc.cfg)})
		if tc.wantErr {
			if !errors.Is(err, adapter.ErrInvalidPayload) {
				t.Errorf("%s: ClassifyEvent() err = %v, want ErrInvalidPayload", tc.name, err)
			}
			continue
		}
		if err != nil || got != (adapter.EventClassification{ProviderEventType: tc.want, CanonicalType: domain.EventUnclassified}) {
			t.Errorf("%s: ClassifyEvent() = (%+v, %v), want type %q", tc.name, got, err, tc.want)
		}
	}
}

func TestVerifySignatureDefaultsReplayWindowAndNow(t *testing.T) {
	t.Parallel()

	secret := []byte("synthetic_custom_primary_secret")
	body := []byte(`{"id":"evt_017"}`)
	fixed := time.Unix(1772359201, 0).UTC()

	for _, tc := range []struct {
		name    string
		cfg     string
		now     time.Time
		window  time.Duration
		age     time.Duration
		wantErr error
	}{
		{name: "zero window and now", age: time.Minute},
		{name: "zero window and now, expired", age: 10 * time.Minute, wantErr: adapter.ErrTimestampExpired},
		{name: "zero window at default edge", now: fixed, age: defaultReplayWindow},
		{name: "zero window past default edge", now: fixed, age: defaultReplayWindow + time.Second, wantErr: adapter.ErrTimestampExpired},
		{name: "negative window uses default", now: fixed, window: -time.Second, age: time.Minute},
		{name: "negative window past default", now: fixed, window: -time.Hour, age: 10 * time.Minute, wantErr: adapter.ErrTimestampExpired},
		{name: "zero window keeps configured window", cfg: `{"replay_window_seconds":30}`, now: fixed, age: time.Minute, wantErr: adapter.ErrTimestampExpired},
	} {
		signedAt := tc.now
		if signedAt.IsZero() {
			signedAt = time.Now()
		}
		ts := strconv.FormatInt(signedAt.Add(-tc.age).Unix(), 10)
		err := New().VerifySignature(t.Context(), adapter.VerifyInput{
			Headers: http.Header{
				DefaultSignatureHeader: {ComputeDefaultSignature(secret, ts, body)},
				DefaultTimestampHeader: {ts},
			},
			RawBody:       body,
			PrimarySecret: secret,
			ReplayWindow:  tc.window,
			SourceConfig:  json.RawMessage(tc.cfg),
			Now:           tc.now,
		})
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: VerifySignature() = %v, want %v", tc.name, err, tc.wantErr)
		}
	}
}
