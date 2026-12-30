package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	newKeyID     = "0198c0de-0000-7000-8000-000000000017"
	newAPIKey    = "brz_test_17_synthetic-created-key"
	newKeyRecord = `{"id":"` + newKeyID + `","environment":"sandbox","name":"oncall","key_prefix":"brz_test_17","scopes":["read","replay"],"created_at":"2026-03-01T00:00:00Z"}`
	newKeyAnswer = `{"key":` + newKeyRecord + `,"api_key":"` + newAPIKey + `"}`
	newKeyLine   = `{"type":"api_key","id":"` + newKeyID + `","name":"oncall","secret":"` + newAPIKey + `"}` + "\n"
)

// runBronze runs the real command tree with vars as its environment.
func runBronze(t *testing.T, vars map[string]string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return runBronzeWithInput(t, vars, strings.NewReader(""), args...)
}

func runBronzeWithInput(t *testing.T, vars map[string]string, stdin io.Reader, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := newRootCmd(lookupIn(vars))
	cmd.SetIn(stdin)
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

// runKeys runs "bronze keys" against handler.
func runKeys(t *testing.T, handler http.HandlerFunc, args ...string) (stdout, stderr string, requests int32, err error) {
	t.Helper()
	return runAPI(t, handler, "", nil, strings.NewReader(""), append([]string{"keys"}, args...)...)
}

// runAPI runs a command against handler, which it reaches under basePath, and checks what holds for every API command.
func runAPI(t *testing.T, handler http.HandlerFunc, basePath string, vars map[string]string, stdin io.Reader, args ...string) (stdout, stderr string, requests int32, err error) {
	t.Helper()
	var count atomic.Int32
	server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		handler(w, r)
	})
	env := map[string]string{"BRONZE_API_URL": server.URL + basePath, "BRONZE_API_KEY": testAPIKey}
	maps.Copy(env, vars)
	stdout, stderr, err = runBronzeWithInput(t, env, stdin, args...)
	if want := "◎ Bronze  sandbox  " + args[0] + " " + args[1] + "\n"; !strings.HasPrefix(stderr, want) {
		t.Errorf("stderr = %q, want it to start with %q", stderr, want)
	}
	streams := stdout + stderr
	if err != nil {
		streams += err.Error()
		if stdout != "" {
			t.Errorf("stdout of a failed command = %q, want nothing", stdout)
		}
	}
	for _, banned := range []string{"\x1b", testAPIKey, newAPIKey, testSourceSecret} {
		if strings.Contains(streams, banned) {
			t.Errorf("the output contains %q:\n%s", banned, streams)
		}
	}
	return stdout, stderr, count.Load(), err
}

func wantInError(t *testing.T, err error, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if err == nil || !strings.Contains(err.Error(), part) {
			t.Errorf("error = %v, want one that contains %q", err, part)
		}
	}
}

func wantNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: error = %v, want no file", filepath.Base(path), err)
	}
}

func TestParseExpiry(t *testing.T) {
	t.Parallel()

	for s, want := range map[string]time.Duration{"90d": 2160 * time.Hour, "36h": 36 * time.Hour, "1h30m": 90 * time.Minute} {
		if got, err := parseExpiry(s); err != nil || got != want {
			t.Errorf("parseExpiry(%q) = %v, %v, want %v", s, got, err, want)
		}
	}
	for _, s := range []string{"", "d", "0d", "-1d", "1.5d", "90", "0s", "-36h", "500ms", "1500ms", "99999999999999d",
		"281474976710657d", // 2^48 + 1 days would overflow to exactly one day
	} {
		if got, err := parseExpiry(s); err == nil {
			t.Errorf("parseExpiry(%q) = %v, want an error", s, got)
		}
	}
	_, err := parseExpiry("40000d")
	wantInError(t, err, "too long")
}

func TestKeysCommands(t *testing.T) {
	t.Parallel()

	t.Run("create", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name       string
			args       []string
			wantBody   string
			wantStdout string
		}{
			{
				name:     "table",
				wantBody: `{"name":"oncall","scopes":["read","replay"]}`,
				wantStdout: "ID                                    NAME    PREFIX       SCOPES       CREATED BY  EXPIRES  STATUS\n" +
					newKeyID + "  oncall  brz_test_17  read,replay  -           never    active\n",
			},
			{
				name:       "JSON with an expiry",
				args:       []string{"--expires-in", "90d", "--json"},
				wantBody:   `{"name":"oncall","scopes":["read","replay"],"expires_in_seconds":7776000}`,
				wantStdout: `{"key":` + newKeyRecord + "}\n",
			},
		} {
			path := filepath.Join(t.TempDir(), "oncall.jsonl")
			stdout, _, _, err := runKeys(t, func(w http.ResponseWriter, r *http.Request) {
				if body, readErr := io.ReadAll(r.Body); readErr != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/api-keys" || string(body) != tc.wantBody {
					t.Errorf("%s: request = %s %s %s, %v, want body %s", tc.name, r.Method, r.URL.Path, body, readErr, tc.wantBody)
				}
				if info, statErr := os.Stat(path); statErr != nil || info.Size() != 0 {
					t.Errorf("%s: secrets file when the request arrives: %v, %v, want an empty file", tc.name, info, statErr)
				}
				answer(http.StatusCreated, newKeyAnswer)(w, r)
			}, append([]string{"create", "--name", "oncall", "--scopes", "read,replay", "--secrets-out", path}, tc.args...)...)
			if err != nil || stdout != tc.wantStdout {
				t.Errorf("%s: error = %v, stdout:\n%s\nwant:\n%s", tc.name, err, stdout, tc.wantStdout)
			}
			if line, readErr := os.ReadFile(path); readErr != nil || string(line) != newKeyLine {
				t.Errorf("%s: secrets file = %q, %v, want %q", tc.name, line, readErr, newKeyLine)
			}
		}
	})

	t.Run("refused before any request", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		existing, missing := filepath.Join(dir, "existing"), filepath.Join(dir, "missing")
		if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		create := []string{"create", "--name", "oncall", "--scopes", "read"}
		for _, tc := range []struct {
			args []string
			want string
		}{
			{create, "--secrets-out"},
			{slices.Concat(create, []string{"--secrets-out", existing}), "file exists"},
			{slices.Concat(create, []string{"--secrets-out", missing, "--expires-in", "90"}), "--expires-in"},
			{slices.Concat(create, []string{"--secrets-out", missing, "--expires-in", ""}), "--expires-in"}, // an unset shell variable must not mean "never"
			{[]string{"revoke", newAPIKey}, "bronze keys list"},                                             // the key itself, not its ID
			{[]string{"revoke", "x" + newKeyID + "y"}, "bronze keys list"},
		} {
			_, _, requests, err := runKeys(t, answer(http.StatusOK, newKeyAnswer), tc.args...)
			wantInError(t, err, tc.want)
			if requests != 0 {
				t.Errorf("%v: %d requests, want 0", tc.args, requests)
			}
		}
		if got, err := os.ReadFile(existing); err != nil || string(got) != "keep" {
			t.Errorf("existing file = %q, %v, want it untouched", got, err)
		}
		wantNoFile(t, missing)
	})

	t.Run("create refused by the server", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "oncall.jsonl")
		_, _, _, err := runKeys(t, answer(http.StatusForbidden, `{"detail":"the creating key does not hold the scope \u001b"}`),
			"create", "--name", "oncall", "--scopes", "payload", "--secrets-out", path)
		wantInError(t, err, "HTTP 403: the creating key does not hold the scope \ufffd")
		if errors.Is(err, errOutcomeUnknown) {
			t.Errorf("error = %v, want a certain refusal", err)
		}
		wantNoFile(t, path)
	})

	for name, handler := range map[string]http.HandlerFunc{
		"dropped connection":                    dropConnection,
		"502":                                   answer(http.StatusBadGateway, "<html>bad gateway</html>"),
		"success without a key or a revocation": answer(http.StatusOK, `{}`),
	} {
		t.Run("outcome unknown after "+name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "oncall.jsonl")
			_, _, _, err := runKeys(t, handler, "create", "--name", "oncall", "--scopes", "read", "--secrets-out", path)
			wantInError(t, err, errOutcomeUnknown.Error(), `"oncall"`, "bronze keys list", "bronze keys revoke")
			wantNoFile(t, path)

			_, _, _, err = runKeys(t, handler, "revoke", newKeyID)
			wantInError(t, err, errOutcomeUnknown.Error(), newKeyID, "again")
		})
	}

	t.Run("list", func(t *testing.T) {
		t.Parallel()
		const (
			parent = "0198c0de-0000-7000-8000-000000000001"
			body   = `{"data":[` +
				`{"id":"` + newKeyID + `","name":"on\u001bcall","key_prefix":"brz_test_1","scopes":["read","replay"],"created_by_key_id":"` + parent + `","expires_at":"2126-03-01T02:00:00+02:00"},` +
				`{"id":"` + newKeyID + `","name":"ci","key_prefix":"brz_test_2","scopes":["ingest"],"expires_at":"2026-03-01T00:00:00Z"},` +
				`{"id":"` + newKeyID + `","name":"ops","key_prefix":"brz_test_3","scopes":["admin"],"expires_at":"2026-03-01T00:00:00Z","revoked_at":"2026-02-01T00:00:00Z"}` +
				`],"next_cursor":"next\u001b17","has_more":true}`
			table = "ID                                    NAME     PREFIX      SCOPES       CREATED BY                            EXPIRES               STATUS\n" +
				newKeyID + "  on\ufffdcall  brz_test_1  read,replay  " + parent + "  2126-03-01T00:00:00Z  active\n" +
				newKeyID + "  ci       brz_test_2  ingest       -                                     2026-03-01T00:00:00Z  expired\n" +
				newKeyID + "  ops      brz_test_3  admin        -                                     2026-03-01T00:00:00Z  revoked\n"
			more = "There are more keys. For the next page, add: --cursor next\ufffd17\n"
		)
		for _, tc := range []struct {
			args       []string
			wantQuery  string
			body       string
			wantStdout string
			wantMore   string
		}{
			{nil, "limit=100", body, table, more},
			{[]string{"--limit", "3", "--cursor", "a&b", "--json"}, "cursor=a%26b&limit=3", body, body + "\n", more},
			{[]string{"--json"}, "limit=100", `{"data":[],"has_more":false}`, `{"data":[],"has_more":false}` + "\n", ""},
		} {
			stdout, stderr, _, err := runKeys(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/api-keys" || r.URL.RawQuery != tc.wantQuery {
					t.Errorf("%v: request = %s %s, want query %s", tc.args, r.Method, r.URL, tc.wantQuery)
				}
				answer(http.StatusOK, tc.body)(w, r)
			}, append([]string{"list"}, tc.args...)...)
			if err != nil || stdout != tc.wantStdout {
				t.Errorf("%v: error = %v, stdout:\n%s\nwant:\n%s", tc.args, err, stdout, tc.wantStdout)
			}
			if _, more, _ := strings.Cut(stderr, "\n"); more != tc.wantMore {
				t.Errorf("%v: stderr after the heading = %q, want %q", tc.args, more, tc.wantMore)
			}
		}
	})

	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		revoked := strings.TrimSuffix(newKeyRecord, "}") + `,"revoked_at":"2026-03-02T00:00:00Z"}`
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"revoke", strings.ToUpper(newKeyID)}, "never    revoked\n"},
			{[]string{"revoke", newKeyID, "--json"}, revoked + "\n"},
		} {
			stdout, _, _, err := runKeys(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/api-keys/"+newKeyID+"/revoke" {
					t.Errorf("request = %s %s", r.Method, r.URL.Path)
				}
				answer(http.StatusOK, revoked)(w, r)
			}, tc.args...)
			if err != nil || !strings.HasSuffix(stdout, tc.want) {
				t.Errorf("%v: stdout, error = %q, %v, want %q", tc.args, stdout, err, tc.want)
			}
		}
	})
}

// Not parallel: the file size limit belongs to the whole process.
func TestKeysCommandsReportUnsavedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oncall.jsonl")
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	full := limit
	full.Cur = 0 // every write to a file now fails, as on a full disk
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &full); err != nil {
		t.Fatal(err)
	}
	_, _, requests, err := runKeys(t, answer(http.StatusCreated, newKeyAnswer), "create", "--name", "oncall", "--scopes", "read", "--secrets-out", path)
	if limitErr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); limitErr != nil {
		t.Fatal(limitErr)
	}
	if requests != 1 {
		t.Errorf("%d requests, want 1", requests)
	}
	wantInError(t, err, "was created", "bronze keys revoke "+newKeyID)
	wantNoFile(t, path)
}

// A closed pipe as standard output would normally end the process before it can say anything, so this needs a process of its own.
func TestKeysCommandsReportUnprintedKey(t *testing.T) {
	if path := os.Getenv("BRONZE_TEST_SECRETS_OUT"); path != "" {
		cmd := NewRootCmd()
		cmd.SetArgs([]string{"keys", "create", "--name", "oncall", "--scopes", "read", "--secrets-out", path})
		fmt.Fprintln(os.Stderr, cmd.ExecuteContext(t.Context()))
		os.Exit(1)
	}
	t.Parallel()

	path := filepath.Join(t.TempDir(), "oncall.jsonl")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestKeysCommandsReportUnprintedKey$")
	child.Env = append(os.Environ(), "BRONZE_TEST_SECRETS_OUT="+path, "BRONZE_API_KEY="+testAPIKey,
		"BRONZE_API_URL="+newTestServer(t, answer(http.StatusCreated, newKeyAnswer)).URL)
	var stderr bytes.Buffer
	child.Stdout, child.Stderr = writer, &stderr
	err = child.Run()
	if got := stderr.String(); child.ProcessState.ExitCode() != 1 || !strings.Contains(got, newKeyID) || !strings.Contains(got, "was created and saved") || strings.Contains(got, newAPIKey) {
		t.Errorf("error = %v, stderr = %q, want exit code 1 and a saved key with its ID", err, got)
	}
	if line, readErr := os.ReadFile(path); readErr != nil || string(line) != newKeyLine {
		t.Errorf("secrets file = %q, %v, want %q", line, readErr, newKeyLine)
	}
}

func TestUnknownSubcommandsFail(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"keys", "revok", newKeyID}, {"tenants", "creat"}, {"sources", "paus", testSourceID}} {
		_, _, err := runBronze(t, nil, args...)
		wantInError(t, err, "unknown command")
	}
}
