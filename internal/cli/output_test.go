package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/living-metal/bronze/internal/db"
)

func TestSafeText(t *testing.T) {
	t.Parallel()

	if got, want := safeText("a\x1b[31mb\u202ec\n\u009bé 決\xff"), "a\ufffd[31mb\ufffdc\ufffd\ufffdé 決\ufffd"; got != want {
		t.Errorf("safeText() = %q, want %q", got, want)
	}
}

func TestWriteHeading(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		env     db.Environment
		command string
		want    string
	}{
		{db.EnvSandbox, "keys create", "◎ Bronze  sandbox  keys create\n"},
		{"", "tenants create", "◎ Bronze  tenants create\n"},
	} {
		var out strings.Builder
		if err := writeHeading(&out, tc.env, tc.command); err != nil || out.String() != tc.want {
			t.Errorf("writeHeading(%q, %q) = %q, %v, want %q", tc.env, tc.command, out.String(), err, tc.want)
		}
	}
}

func TestWriteTable(t *testing.T) {
	t.Parallel()

	var out strings.Builder
	err := writeTable(&out, []string{"ID", "NAME", "STATUS"}, [][]string{{"key_1", "on\tcall\x1b[2J", "active"}, {"key_22", "ops", "revoked"}})
	want := "ID      NAME         STATUS\n" +
		"key_1   on\ufffdcall\ufffd[2J  active\n" +
		"key_22  ops          revoked\n"
	if err != nil || out.String() != want {
		t.Errorf("writeTable() error = %v, output:\n%s\nwant:\n%s", err, out.String(), want)
	}
}

func TestWriteJSON(t *testing.T) {
	t.Parallel()

	const (
		body    = `{"z":9007199254740993,"api_key":"synthetic-canary","key":{"api_key":"nested","amount":1.10},"name":"é<\n` + "\u202e\u009b\u007f\U000e0041" + `"}`
		visible = `"name":"é<\n\u202e\u009b\u007f\udb40\udc41"}` + "\n"
	)
	for _, tc := range []struct {
		omit []string
		want string
	}{
		{nil, `{"z":9007199254740993,"api_key":"synthetic-canary","key":{"api_key":"nested","amount":1.10},` + visible},
		{[]string{"api_key"}, `{"key":{"api_key":"nested","amount":1.10},` + visible[:len(visible)-2] + `,"z":9007199254740993}` + "\n"},
	} {
		var out bytes.Buffer
		if err := writeJSON(&out, json.RawMessage(body), tc.omit...); err != nil || out.String() != tc.want {
			t.Errorf("writeJSON(omit %v) = %q, %v, want %q", tc.omit, out.String(), err, tc.want)
		}
		var got, want struct{ Name string }
		if err := errors.Join(json.Unmarshal(out.Bytes(), &got), json.Unmarshal([]byte(body), &want)); err != nil || got != want {
			t.Errorf("writeJSON(omit %v) decodes to %+q, %v, want %+q", tc.omit, got, err, want)
		}
	}
}
