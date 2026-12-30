package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/sources"
)

const (
	testSourceSecret = "whsec_synthetic-source-secret"
	testSourceID     = "0198c0de-0000-7000-8000-000000000021"
	otherSourceID    = "0198c0de-0000-7000-8000-000000000022"

	sourceFields = `"id":"` + testSourceID + `","name":"card payments","provider":"stripe","status":"active","config":{"exact":1.10},` +
		`"replay_window_seconds":300,"ingest_path":"/v1/ingest/` + testSourceID + `"`
	sourceAnswer   = `{` + sourceFields + `,"has_secondary_secret":false}`
	rotatedAnswer  = `{` + sourceFields + `,"has_secondary_secret":true,"secret_rotated_at":"2026-03-01T02:00:00+02:00"}`
	finishedAnswer = `{` + sourceFields + `,"has_secondary_secret":false,"secret_rotated_at":"2026-03-01T02:00:00+02:00"}`
)

// runSources runs "bronze sources" against handler behind a path prefix.
// The secret comes from stdin when args hold --secret-stdin, and from the environment otherwise.
func runSources(t *testing.T, handler http.HandlerFunc, args ...string) (stdout, stderr string, requests int32, err error) {
	t.Helper()
	vars, stdin := map[string]string{"BRONZE_SOURCE_SECRET": testSourceSecret}, ""
	if slices.Contains(args, "--secret-stdin") {
		vars, stdin = nil, testSourceSecret+"\n"
	}
	return runAPI(t, handler, "/bronze/", vars, strings.NewReader(stdin), append([]string{"sources"}, args...)...)
}

func TestReadSourceSecret(t *testing.T) {
	t.Parallel()

	longest := strings.Repeat("x", 1024)
	for _, tc := range []struct {
		name      string
		variable  string
		stdin     string
		fromStdin bool
		want      string // empty means an error
	}{
		{"LF", "", testSourceSecret + "\n", true, testSourceSecret},
		{"CRLF", "", testSourceSecret + "\r\n", true, testSourceSecret},
		{"no line ending", "", testSourceSecret, true, testSourceSecret},
		{"other whitespace is left to the server", "", " " + testSourceSecret + "\t\n", true, " " + testSourceSecret + "\t"},
		{"longest", "", longest + "\r\n", true, longest},
		{"variable", testSourceSecret, "ignored", false, testSourceSecret},
		{"empty", "", "", true, ""},
		{"only a line ending", "", "\r\n", true, ""},
		{"two lines", "", testSourceSecret + "\nsecond", true, ""},
		{"two line endings", "", testSourceSecret + "\n\n", true, ""},
		{"too long", "", longest + "x\n", true, ""},
		{"second line past the read limit", "", longest + "\r\n" + testSourceSecret, true, ""},
		{"both", testSourceSecret, testSourceSecret, true, ""},
		{"neither", "", testSourceSecret, false, ""},
	} {
		got, err := readSourceSecret(lookupIn(map[string]string{"BRONZE_SOURCE_SECRET": tc.variable}), strings.NewReader(tc.stdin), tc.fromStdin)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: %d bytes, error = %v, want %d bytes", tc.name, len(got), err, len(tc.want))
		}
		if err != nil && (strings.Contains(err.Error(), testSourceSecret) || strings.Contains(err.Error(), "xxx")) {
			t.Errorf("%s: the error contains the secret", tc.name)
		}
	}
}

func TestResolveID(t *testing.T) {
	t.Parallel()

	const (
		first  = `{"id":"` + testSourceID + `","name":"a&b"}`
		second = `{"id":"` + otherSourceID + `","name":"a&b"}`
		other  = `{"id":"` + otherSourceID + `","name":"A&B"}`
	)
	for _, tc := range []struct {
		name         string
		ref          string
		data         string
		wantRequests int
		wantError    []string // none means testSourceID
	}{
		{"UUID, even when another source has it as its name", testSourceID, `{"id":"` + otherSourceID + `","name":"` + testSourceID + `"}`, 0, nil},
		{"UUID in capitals", strings.ToUpper(testSourceID), "", 0, nil},
		{"name that holds a UUID", "x" + otherSourceID + "y", `{"id":"` + testSourceID + `","name":"x` + otherSourceID + `y"}`, 1, nil},
		{"name that is a UUID without hyphens", strings.ReplaceAll(otherSourceID, "-", ""), "", 1, []string{"no source named"}},
		{"name", "a&b", first, 1, nil},
		{"name among others", "a&b", other + "," + first, 1, nil},
		{"no match", "a&b", "", 1, []string{`no source named "a&b"`}},
		{"filter ignored", "a&b", other, 1, []string{`no source named "a&b"`}},
		{"two matches", "a&b", first + "," + second, 1, []string{`"a&b"`, testSourceID, otherSourceID}},
		{"empty", "", first, 0, []string{"empty"}},
	} {
		requests := 0
		client := newTestClient(t, newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			requests++
			if r.Method != http.MethodGet || r.URL.Path != "/v1/things" || r.URL.RawQuery != (url.Values{"name": {tc.ref}}).Encode() {
				t.Errorf("%s: request = %s %s", tc.name, r.Method, r.URL)
			}
			answer(http.StatusOK, `{"data":[`+tc.data+`]}`)(w, r)
		}).URL)
		id, err := resolveID(t.Context(), client, "/v1/things", "source", tc.ref)
		if requests != tc.wantRequests {
			t.Errorf("%s: %d requests, want %d", tc.name, requests, tc.wantRequests)
		}
		if tc.wantError != nil {
			wantInError(t, err, tc.wantError...)
		} else if err != nil || id != uuid.MustParse(testSourceID) {
			t.Errorf("%s: ID = %s, %v, want %s", tc.name, id, err, testSourceID)
		}
	}
}

func TestSourcesCommands(t *testing.T) {
	t.Parallel()

	const (
		header    = "ID                                    NAME           PROVIDER  STATUS  REPLAY WINDOW  PREVIOUS SECRET                      WEBHOOK URL\n"
		narrow    = "ID                                    NAME           PROVIDER  STATUS  REPLAY WINDOW  PREVIOUS SECRET  WEBHOOK URL\n"
		row       = testSourceID + "  card payments  stripe    active  5m0s           "
		ingestURL = "/bronze/v1/ingest/" + testSourceID + "\n"
	)
	dir := t.TempDir()
	writeFile := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	config := writeFile("config.json", "{\n  \"exact\": 1.10,\n  \"big\": 12345678901234567890\n}\n")
	const sentConfig = `"config":{"exact":1.10,"big":12345678901234567890}`

	// Every command that succeeds: what it sends and what it prints.
	for _, tc := range []struct {
		args        []string
		wantRequest string // SECRET stands for the signing secret
		answer      string
		wantStdout  string // HOST stands for the server's address
	}{
		{
			[]string{"create", "--name", "card payments", "--provider", "stripe"},
			`POST /v1/sources {"name":"card payments","provider":"stripe","signing_secret":"SECRET"}`,
			sourceAnswer, narrow + row + "none             HOST" + ingestURL,
		},
		{
			[]string{"create", "--name", "card payments", "--provider", "stripe", "--config", config, "--replay-window", "24h", "--secret-stdin", "--json"},
			`POST /v1/sources {"name":"card payments","provider":"stripe",` + sentConfig + `,"replay_window_seconds":86400,"signing_secret":"SECRET"}`,
			sourceAnswer, sourceAnswer + "\n",
		},
		{[]string{"get", testSourceID}, "GET /v1/sources/" + testSourceID + " ", finishedAnswer, narrow + row + "none             HOST" + ingestURL},
		{[]string{"get", testSourceID}, "GET /v1/sources/" + testSourceID + " ", rotatedAnswer, header + row + "accepted since 2026-03-01T00:00:00Z  HOST" + ingestURL},
		{[]string{"get", testSourceID, "--json"}, "GET /v1/sources/" + testSourceID + " ", rotatedAnswer, rotatedAnswer + "\n"},
		{
			[]string{"update", testSourceID, "--name", "card payments"},
			"PATCH /v1/sources/" + testSourceID + ` {"name":"card payments"}`,
			sourceAnswer, narrow + row + "none             HOST" + ingestURL,
		},
		{
			[]string{"update", testSourceID, "--config", config, "--replay-window", "5m", "--json"},
			"PATCH /v1/sources/" + testSourceID + ` {` + sentConfig + `,"replay_window_seconds":300}`,
			sourceAnswer, sourceAnswer + "\n",
		},
		{[]string{"pause", testSourceID, "--json"}, "POST /v1/sources/" + testSourceID + `/status {"status":"paused"}`, sourceAnswer, sourceAnswer + "\n"},
		{[]string{"resume", testSourceID}, "POST /v1/sources/" + testSourceID + `/status {"status":"active"}`, sourceAnswer, narrow + row + "none             HOST" + ingestURL},
		{[]string{"disable", testSourceID, "--json"}, "POST /v1/sources/" + testSourceID + `/status {"status":"disabled"}`, sourceAnswer, sourceAnswer + "\n"},
		{
			[]string{"rotate-secret", testSourceID, "--secret-stdin"},
			"POST /v1/sources/" + testSourceID + `/rotate-secret {"signing_secret":"SECRET"}`,
			rotatedAnswer, header + row + "accepted since 2026-03-01T00:00:00Z  HOST" + ingestURL,
		},
		{[]string{"finish-rotation", testSourceID}, "DELETE /v1/sources/" + testSourceID + "/secondary-secret ", finishedAnswer, "Only the current secret is accepted.\n"},
		{[]string{"finish-rotation", testSourceID, "--json"}, "DELETE /v1/sources/" + testSourceID + "/secondary-secret ", finishedAnswer, finishedAnswer + "\n"},
	} {
		t.Run(strings.Join(tc.args[:2], " "), func(t *testing.T) {
			t.Parallel()
			var host string
			stdout, _, requests, err := runSources(t, func(w http.ResponseWriter, r *http.Request) {
				host = "http://" + r.Host
				body, readErr := io.ReadAll(r.Body)
				if got := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/bronze") + " " + strings.ReplaceAll(string(body), testSourceSecret, "SECRET"); readErr != nil || got != tc.wantRequest {
					t.Errorf("request = %s, %v, want %s", got, readErr, tc.wantRequest)
				}
				answer(http.StatusOK, tc.answer)(w, r)
			}, tc.args...)
			if want := strings.ReplaceAll(tc.wantStdout, "HOST", host); err != nil || requests != 1 || stdout != want {
				t.Errorf("%d requests, error = %v, stdout:\n%s\nwant:\n%s", requests, err, stdout, want)
			}
		})
	}

	t.Run("list", func(t *testing.T) {
		t.Parallel()
		const (
			second = `{"id":"` + otherSourceID + `","name":"b\u001bank","provider":"custom_hmac","status":"paused","replay_window_seconds":60,"ingest_path":"/v1/ingest/` + otherSourceID + `"}`
			body   = `{"data":[` + rotatedAnswer + `,` + second + `],"next_cursor":"next\u001b17","has_more":true}`
			table  = "ID                                    NAME           PROVIDER     STATUS  REPLAY WINDOW  PREVIOUS SECRET                      WEBHOOK URL\n" +
				testSourceID + "  card payments  stripe       active  5m0s           accepted since 2026-03-01T00:00:00Z  HOST/bronze/v1/ingest/" + testSourceID + "\n" +
				otherSourceID + "  b\ufffdank          custom_hmac  paused  1m0s           none                                 HOST/bronze/v1/ingest/" + otherSourceID + "\n"
			more = "There are more sources. For the next page, add: --cursor next\ufffd17\n"
		)
		for _, tc := range []struct {
			args       []string
			wantQuery  string
			body       string
			wantStdout string
			wantMore   string
		}{
			{nil, "limit=100", body, table, more},
			{[]string{"--status", "paused", "--limit", "3", "--cursor", "a&b", "--json"}, "cursor=a%26b&limit=3&status=paused", body, body + "\n", more},
			{[]string{"--json"}, "limit=100", `{"data":[],"has_more":false}`, `{"data":[],"has_more":false}` + "\n", ""},
		} {
			var host string
			stdout, stderr, _, err := runSources(t, func(w http.ResponseWriter, r *http.Request) {
				host = "http://" + r.Host
				if r.Method != http.MethodGet || r.URL.Path != "/bronze/v1/sources" || r.URL.RawQuery != tc.wantQuery {
					t.Errorf("%v: request = %s %s, want query %s", tc.args, r.Method, r.URL, tc.wantQuery)
				}
				answer(http.StatusOK, tc.body)(w, r)
			}, append([]string{"list"}, tc.args...)...)
			if want := strings.ReplaceAll(tc.wantStdout, "HOST", host); err != nil || stdout != want {
				t.Errorf("%v: error = %v, stdout:\n%s\nwant:\n%s", tc.args, err, stdout, want)
			}
			if _, more, _ := strings.Cut(stderr, "\n"); more != tc.wantMore {
				t.Errorf("%v: stderr after the heading = %q, want %q", tc.args, more, tc.wantMore)
			}
		}
	})

	t.Run("refused before any request", func(t *testing.T) {
		t.Parallel()
		create := []string{"create", "--name", "card payments", "--provider", "stripe"}
		secretFile := writeFile("secret.txt", testSourceSecret)
		cases := []struct {
			args []string
			want string
		}{
			{slices.Concat(create, []string{"--replay-window", "1500ms"}), "--replay-window"},
			{slices.Concat(create, []string{"--replay-window", "0s"}), "--replay-window"},
			{slices.Concat(create, []string{"--replay-window", "4294967596s"}), "--replay-window"}, // 2^32 + 300 seconds would overflow to 300
			{[]string{"update", testSourceID, "--replay-window", "0s"}, "--replay-window"},
			{slices.Concat(create, []string{"--config", filepath.Join(dir, "missing")}), "--config"},
			{slices.Concat(create, []string{"--config", ""}), "--config"}, // an unset shell variable must not mean "no config"
			{slices.Concat(create, []string{"--config", writeFile("array.json", `[{}]`)}), "one JSON object"},
			{slices.Concat(create, []string{"--config", writeFile("null.json", `null`)}), "one JSON object"},
			{slices.Concat(create, []string{"--config", writeFile("two.json", `{}{}`)}), "one JSON object"},
			{[]string{"update", testSourceID, "--config", secretFile}, "one JSON object"},
			{[]string{"rotate-secret", testSourceSecret}, "not the signing secret"},
			{[]string{"rotate-secret", testSourceSecret, "--secret-stdin"}, "not the signing secret"},
		}
		for _, args := range [][]string{{"get"}, {"update", "--name", "x"}, {"pause"}, {"resume"}, {"disable"}, {"rotate-secret"}, {"finish-rotation"}} {
			cases = append(cases, struct {
				args []string
				want string
			}{append(args, ""), "is empty"}) // the server would read an empty name as "any source"
		}
		for _, tc := range cases {
			_, _, requests, err := runSources(t, answer(http.StatusOK, `{"data":[`+sourceAnswer+`]}`), tc.args...)
			wantInError(t, err, tc.want)
			if requests != 0 {
				t.Errorf("%s, %s: %d requests, want 0", tc.args[0], tc.want, requests)
			}
		}

		for _, args := range [][]string{create, {"rotate-secret", "card payments"}} {
			_, _, requests, err := runAPI(t, answer(http.StatusOK, sourceAnswer), "", nil, strings.NewReader(testSourceSecret), append([]string{"sources"}, args...)...)
			wantInError(t, err, "BRONZE_SOURCE_SECRET", "--secret-stdin")
			if requests != 0 {
				t.Errorf("%v without a secret: %d requests, want 0", args, requests)
			}
		}
	})

	t.Run("flags are checked before the secret is read", func(t *testing.T) {
		t.Parallel()
		stdin := strings.NewReader(testSourceSecret)
		_, _, _, err := runAPI(t, answer(http.StatusOK, sourceAnswer), "", nil, stdin,
			"sources", "create", "--name", "x", "--provider", "stripe", "--secret-stdin", "--config", filepath.Join(dir, "missing"))
		wantInError(t, err, "--config")
		if stdin.Len() != len(testSourceSecret) {
			t.Error("the secret was read")
		}
	})

	t.Run("wrong usage", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"update", testSourceID}, "at least one"},
			{[]string{"update", testSourceID, "--json"}, "at least one"},
			// The secret in a wrong place must not reach the error.
			{[]string{"create", "--name", "x", "--provider", "stripe", "--secret-stdin", testSourceSecret}, "arg"},
			{[]string{"rotate-secret", "x", "--secret-stdin", testSourceSecret}, "arg"},
			{[]string{"rotate-secret", "x", "--secret-stdin=" + testSourceSecret}, "--secret-stdin takes no value"},
			{[]string{"create", "--secret-stdin=" + testSourceSecret}, "--secret-stdin takes no value"},
		} {
			stdout, stderr, err := runBronze(t, nil, append([]string{"sources"}, tc.args...)...)
			wantInError(t, err, tc.want)
			if err != nil && strings.Contains(stdout+stderr+err.Error(), testSourceSecret) {
				t.Errorf("sources %s: the output contains the secret", tc.args[0])
			}
		}
	})

	t.Run("refused by the server", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			args []string
			text string
		}{
			{[]string{"rotate-secret", testSourceID}, sources.ErrRotationInProgress.Error()},
			{[]string{"update", testSourceID, "--config", config}, "webhooks from this source are still being processed; pause the source, wait and try again"},
		} {
			_, _, _, err := runSources(t, answer(http.StatusConflict, `{"detail":"`+tc.text+`"}`), tc.args...)
			wantInError(t, err, "HTTP 409: "+tc.text)
			if errors.Is(err, errOutcomeUnknown) {
				t.Errorf("%v: error = %v, want a certain refusal", tc.args, err)
			}
		}
	})

	for name, change := range map[string]http.HandlerFunc{
		"dropped connection":       dropConnection,
		"502":                      answer(http.StatusBadGateway, "<html>bad gateway</html>"),
		"success without a source": answer(http.StatusOK, `{}`),
	} {
		t.Run("outcome unknown after "+name, func(t *testing.T) {
			t.Parallel()
			handler := func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					answer(http.StatusOK, `{"data":[`+sourceAnswer+`]}`)(w, r)
					return
				}
				change(w, r)
			}
			_, _, _, err := runSources(t, handler, "create", "--name", "card payments", "--provider", "stripe")
			wantInError(t, err, errOutcomeUnknown.Error(), `"card payments"`, "bronze sources list")

			for _, args := range [][]string{{"rotate-secret"}, {"finish-rotation"}, {"pause"}, {"update", "--name", "new"}} {
				_, _, _, err = runSources(t, handler, append(args, "card payments")...)
				wantInError(t, err, errOutcomeUnknown.Error(), `"card payments"`, "bronze sources get "+testSourceID)
			}
		})
	}

	t.Run("get with an answer that is not the source", func(t *testing.T) {
		t.Parallel()
		for _, body := range []string{`{}`, `{"id":"` + otherSourceID + `"}`} {
			_, _, _, err := runSources(t, answer(http.StatusOK, body), "get", testSourceID)
			wantInError(t, err, "does not show the source")
		}
	})

	t.Run("finish-rotation while the previous secret is still accepted", func(t *testing.T) {
		t.Parallel()
		_, _, _, err := runSources(t, answer(http.StatusOK, rotatedAnswer), "finish-rotation", testSourceID)
		wantInError(t, err, "still accepted")
	})
}

// interruptingStdin sends SIGINT when it is read, as Ctrl-C does, and then holds the read for longer than the test should take.
type interruptingStdin struct{}

func (interruptingStdin) Read([]byte) (int, error) {
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		return 0, err
	}
	time.Sleep(10 * time.Second)
	return 0, io.EOF
}

// Not parallel: signals reach the whole process.
func TestSourcesCommandsStopWaitingForSecretOnSignal(t *testing.T) {
	_, _, requests, err := runAPI(t, answer(http.StatusOK, sourceAnswer), "", nil, interruptingStdin{}, "sources", "rotate-secret", testSourceID, "--secret-stdin")
	if !errors.Is(err, context.Canceled) || requests != 0 {
		t.Errorf("%d requests, error = %v, want none and a canceled command", requests, err)
	}
}
