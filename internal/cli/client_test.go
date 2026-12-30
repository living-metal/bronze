package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/living-metal/bronze/internal/db"
)

const testAPIKey = "brz_test_12345678_synthetic-client-key"

func lookupIn(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := vars[name]
		return value, ok
	}
}

func newTestClient(t *testing.T, baseURL string) *apiClient {
	t.Helper()
	client, err := newAPIClient(lookupIn(map[string]string{"BRONZE_API_URL": baseURL, "BRONZE_API_KEY": testAPIKey}), io.Discard)
	if err != nil {
		t.Fatalf("newAPIClient(%q) error = %v", baseURL, err)
	}
	client.wait = func(context.Context, time.Duration) error { return nil }
	return client
}

func newTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

// answer replies with a fixed status and body.
func answer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}
}

// dropConnection closes the connection without an answer.
func dropConnection(http.ResponseWriter, *http.Request) {
	panic(http.ErrAbortHandler)
}

func TestClientConfiguration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		vars    map[string]string
		wantURL string
		wantEnv db.Environment
	}{
		{"default URL, sandbox key", map[string]string{"BRONZE_API_KEY": testAPIKey}, "http://localhost:8080/v1/sources", db.EnvSandbox},
		{"empty URL, live key", map[string]string{"BRONZE_API_URL": "", "BRONZE_API_KEY": "brz_live_12345678_synthetic-client-key"}, "http://localhost:8080/v1/sources", db.EnvLive},
		{"own URL", map[string]string{"BRONZE_API_URL": "https://ops.example.com", "BRONZE_API_KEY": testAPIKey}, "https://ops.example.com/v1/sources", db.EnvSandbox},
	} {
		client, err := newAPIClient(lookupIn(tc.vars), io.Discard)
		if err != nil {
			t.Errorf("%s: error = %v", tc.name, err)
			continue
		}
		if got := client.publicURL("/v1/sources"); got != tc.wantURL || client.env != tc.wantEnv {
			t.Errorf("%s: URL, environment = %q, %q, want %q, %q", tc.name, got, client.env, tc.wantURL, tc.wantEnv)
		}
		if transport, ok := client.http.Transport.(*http.Transport); !ok || transport.Proxy != nil || client.http.Timeout != 30*time.Second {
			t.Errorf("%s: transport %T may use a proxy, or timeout %v is not 30s", tc.name, client.http.Transport, client.http.Timeout)
		}
	}

	for _, key := range []string{"", "canary", "brz_prod_12345678_synthetic-canary", "brz_test_12345678", testAPIKey + "\ncanary"} {
		_, err := newAPIClient(lookupIn(map[string]string{"BRONZE_API_KEY": key}), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "BRONZE_API_KEY") {
			t.Errorf("key %q: error = %v, want one that names BRONZE_API_KEY", key, err)
		} else if strings.Contains(err.Error(), "canary") || strings.Contains(err.Error(), "12345678") {
			t.Errorf("key %q: error %q contains the key", key, err)
		}
	}

	for _, rawURL := range []string{
		"ftp://ops.example.com", "ops.example.com", "localhost:8080", "http://", "http://:8080", "http://%zz",
		"https://operator:canary@ops.example.com", "https://ops.example.com?token=canary", "https://ops.example.com?",
		"https://ops.example.com#canary", "https://ops.example.com#",
	} {
		_, err := newAPIClient(lookupIn(map[string]string{"BRONZE_API_URL": rawURL, "BRONZE_API_KEY": testAPIKey}), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "BRONZE_API_URL") {
			t.Errorf("URL %q: error = %v, want one that names BRONZE_API_URL", rawURL, err)
		} else if strings.Contains(err.Error(), "canary") {
			t.Errorf("URL %q: error %q contains its credentials", rawURL, err)
		}
	}
}

func TestClientJoinsPathPrefix(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
		}
		if r.Method != http.MethodPost || r.RequestURI != "/bronze/v1/sources?name=a+%26+b" || string(body) != `{"name":"ops"}` {
			t.Errorf("request = %s %s %s", r.Method, r.RequestURI, body)
		}
		if r.Header.Get("Authorization") != "Bearer "+testAPIKey || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Authorization or Content-Type is wrong, Content-Type = %q", r.Header.Get("Content-Type"))
		}
		answer(http.StatusCreated, `{"id":"src_1"}`)(w, r)
	})

	for _, base := range []string{server.URL + "/bronze/", server.URL + "/bronze"} {
		client := newTestClient(t, base)
		var out struct{ ID string }
		raw, err := client.do(t.Context(), http.MethodPost, "/v1/sources", url.Values{"name": {"a & b"}}, map[string]string{"name": "ops"}, &out)
		if err != nil || out.ID != "src_1" || string(raw) != `{"id":"src_1"}` {
			t.Errorf("do() = %s, %v, decoded ID %q", raw, err, out.ID)
		}
		if got, want := client.publicURL("/v1/ingest/x"), server.URL+"/bronze/v1/ingest/x"; got != want {
			t.Errorf("publicURL() = %q, want %q", got, want)
		}
	}
}

func TestClientPlainHTTPWarning(t *testing.T) {
	t.Parallel()

	for rawURL, want := range map[string]int{
		"http://10.0.0.5":         1,
		"http://localhost.evil":   1,
		"http://localhost":        0,
		"http://LOCALHOST:8080":   0,
		"http://127.0.0.1":        0,
		"http://[::1]":            0,
		"https://10.0.0.5":        0,
		"https://ops.example.com": 0,
	} {
		var stderr bytes.Buffer
		if _, err := newAPIClient(lookupIn(map[string]string{"BRONZE_API_URL": rawURL, "BRONZE_API_KEY": testAPIKey}), &stderr); err != nil {
			t.Errorf("%s: error = %v", rawURL, err)
		}
		if got := strings.Count(stderr.String(), "warning:"); got != want || strings.Contains(stderr.String(), testAPIKey) {
			t.Errorf("%s: stderr = %q, want %d warnings without the key", rawURL, stderr.String(), want)
		}
	}
}

func TestClientNeverFollowsRedirects(t *testing.T) {
	t.Parallel()

	var reached atomic.Int32
	target := newTestServer(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	})

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		_, err := newTestClient(t, server.URL).do(t.Context(), method, "/v1/sources", nil, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "BRONZE_API_URL") {
			t.Errorf("%s: error = %v, want one that says to change BRONZE_API_URL", method, err)
		}
	}
	if got := reached.Load(); got != 0 {
		t.Errorf("the redirect target received %d requests, want 0", got)
	}
}

func TestClientRetriesOnly429(t *testing.T) {
	t.Parallel()

	t.Run("succeeds after waiting", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if body, err := io.ReadAll(r.Body); err != nil || string(body) != `{"name":"ops"}` {
				t.Errorf("request body = %q, %v", body, err)
			}
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				answer(http.StatusTooManyRequests, "")(w, r)
				return
			}
			answer(http.StatusCreated, `{}`)(w, r)
		})
		client := newTestClient(t, server.URL)
		var waits []time.Duration
		client.wait = func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			return nil
		}
		_, err := client.do(t.Context(), http.MethodPost, "/", nil, map[string]string{"name": "ops"}, nil)
		if err != nil || calls.Load() != 2 || !slices.Equal(waits, []time.Duration{time.Second}) {
			t.Errorf("error = %v after %d calls and waits %v, want success after 2 calls and 1s", err, calls.Load(), waits)
		}
	})

	t.Run("gives up after 5 retries", func(t *testing.T) {
		t.Parallel()
		retryAfter := []string{"", "0", "30", "3600", "soon", "1"}
		var calls atomic.Int32
		server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", retryAfter[(int(calls.Add(1))-1)%len(retryAfter)])
			answer(http.StatusTooManyRequests, `{"detail":"tenant api rate limit exceeded"}`)(w, r)
		})
		client := newTestClient(t, server.URL)
		var waits []time.Duration
		client.wait = func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			return nil
		}
		_, err := client.do(t.Context(), http.MethodPost, "/", nil, nil, nil)
		var refused *apiError
		if !errors.As(err, &refused) || refused.Status != http.StatusTooManyRequests || calls.Load() != 6 {
			t.Errorf("error = %v after %d calls, want a 429 apiError after 6", err, calls.Load())
		}
		if want := []time.Duration{time.Second, time.Second, 30 * time.Second, time.Minute, time.Second}; !slices.Equal(waits, want) {
			t.Errorf("waits = %v, want %v", waits, want)
		}
	})

	for name, handler := range map[string]http.HandlerFunc{
		"500":                answer(http.StatusInternalServerError, ""),
		"502":                answer(http.StatusBadGateway, ""),
		"503":                answer(http.StatusServiceUnavailable, ""),
		"dropped connection": dropConnection,
	} {
		t.Run("sends once on "+name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Retry-After", "1")
				handler(w, r)
			})
			_, err := newTestClient(t, server.URL).do(t.Context(), http.MethodPost, "/", nil, nil, nil)
			if err == nil || calls.Load() != 1 {
				t.Errorf("error = %v after %d calls, want an error after 1", err, calls.Load())
			}
		})
	}

	t.Run("canceling ends the wait", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "60")
			answer(http.StatusTooManyRequests, "")(w, r)
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := newTestClient(t, server.URL)
		client.wait = func(ctx context.Context, d time.Duration) error {
			cancel()
			return waitFor(ctx, d)
		}
		_, err := client.do(ctx, http.MethodPost, "/", nil, nil, nil)
		if !errors.Is(err, context.Canceled) || errors.Is(err, errOutcomeUnknown) || calls.Load() != 1 {
			t.Errorf("error = %v after %d calls, want canceled and refused after 1", err, calls.Load())
		}
	})

	t.Run("waits the whole time by default", func(t *testing.T) {
		t.Parallel()
		client, err := newAPIClient(lookupIn(map[string]string{"BRONZE_API_KEY": testAPIKey}), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			if err := client.wait(t.Context(), time.Minute); err != nil || time.Since(start) != time.Minute {
				t.Errorf("wait() = %v after %v, want nil after 1m", err, time.Since(start))
			}
		})
	})
}

func TestClientOutcomeUnknown(t *testing.T) {
	t.Parallel()

	const problem = `{"title":"Synthetic","detail":"synthetic problem"}`
	type outcome struct {
		handler http.HandlerFunc
		unknown bool
	}
	cases := map[string]outcome{
		"closed without an answer": {dropConnection, true},
		"cut-off 201": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			answer(http.StatusCreated, `{"id":"src_1"}`)(w, r)
		}, true},
		"201 with invalid JSON": {answer(http.StatusCreated, `{"id":`), true},
		"201 of another shape":  {answer(http.StatusCreated, `{"id":17}`), true},
		"500 problem":           {answer(http.StatusInternalServerError, problem), true},
		"HTML 502":              {answer(http.StatusBadGateway, "<html>bad gateway</html>"), true},
		"503":                   {answer(http.StatusServiceUnavailable, ""), true},
		"504":                   {answer(http.StatusGatewayTimeout, ""), true},
		"cut-off 400": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			answer(http.StatusBadRequest, problem)(w, r)
		}, false},
	}
	for _, status := range []int{307, 400, 401, 403, 404, 409, 422, 429} {
		cases[fmt.Sprint(status)] = outcome{answer(status, problem), false}
	}

	check := func(t *testing.T, baseURL string, unknown bool) {
		t.Helper()
		for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodGet} {
			var out struct{ ID string }
			_, err := newTestClient(t, baseURL).do(t.Context(), method, "/v1/sources", nil, nil, &out)
			if want := unknown && method != http.MethodGet; err == nil || errors.Is(err, errOutcomeUnknown) != want {
				t.Errorf("%s: error = %v, want an error with outcome unknown = %t", method, err, want)
			}
		}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check(t, newTestServer(t, tc.handler).URL, tc.unknown)
		})
	}
	t.Run("canceled after the server received it", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		server := newTestServer(t, func(_ http.ResponseWriter, r *http.Request) {
			cancel()
			<-r.Context().Done()
		})
		_, err := newTestClient(t, server.URL).do(ctx, http.MethodPost, "/", nil, nil, nil)
		if !errors.Is(err, errOutcomeUnknown) || !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want canceled with an unknown outcome", err)
		}
	})
	t.Run("429, then dropped on the retry", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		server := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				answer(http.StatusTooManyRequests, problem)(w, r)
				return
			}
			dropConnection(w, r)
		})
		_, err := newTestClient(t, server.URL).do(t.Context(), http.MethodPost, "/", nil, nil, nil)
		if !errors.Is(err, errOutcomeUnknown) || calls.Load() != 2 {
			t.Errorf("error = %v after %d calls, want an unknown outcome after 2", err, calls.Load())
		}
	})
	t.Run("refused connection", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewServer(http.NotFoundHandler())
		server.Close()
		check(t, server.URL, false)
	})
}

func TestClientErrorText(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, method, body, want string
		status                   int
	}{
		{
			name: "problem", method: http.MethodPost, status: http.StatusUnprocessableEntity,
			body: `{"detail":"validation \u001b[31mfailed","errors":[{"location":"body.name","message":"too\u202e long","value":"canary"},{"message":"no location"}]}`,
			want: "the server answered HTTP 422: validation \ufffd[31mfailed\n  body.name: too\ufffd long\n  no location",
		},
		{name: "HTML", method: http.MethodGet, status: http.StatusBadGateway, body: "<html>canary</html>", want: "the server answered HTTP 502"},
		{
			name: "problem on a write that may have been applied", method: http.MethodPost, status: http.StatusInternalServerError,
			body: `{"detail":"internal server error"}`, want: "the change may have been applied: the server answered HTTP 500: internal server error",
		},
		// A create response holds a one-time secret, so not even a parser message may quote it.
		{name: "unreadable success", method: http.MethodGet, status: http.StatusOK, body: "canary", want: "the server's answer is not the expected JSON"},
	} {
		server := newTestServer(t, answer(tc.status, tc.body))
		if _, err := newTestClient(t, server.URL).do(t.Context(), tc.method, "/", nil, nil, nil); err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %q, want %q", tc.name, err, tc.want)
		}
	}
}

func TestClientCertificateErrorIsSafe(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"evil\x1b[2J.example"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()

	client := newTestClient(t, strings.Replace(server.URL, "127.0.0.1", "localhost", 1))
	// Setting RootCAs selects Go's verifier on every platform. It checks the name before trust.
	client.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}
	_, err = client.do(t.Context(), http.MethodPost, "/", nil, nil, nil)
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) || errors.Is(err, errOutcomeUnknown) {
		t.Fatalf("error = %q, want a refused x509.HostnameError", err)
	}
	if text := err.Error(); strings.Contains(text, "\x1b") || !strings.Contains(text, "evil\ufffd[2J.example") {
		t.Errorf("error = %q, want the escape code replaced", text)
	}
}

func TestClientLimitsResponseSize(t *testing.T) {
	t.Parallel()

	for size, wantOK := range map[int]bool{16 << 20: true, 16<<20 + 1: false} {
		server := newTestServer(t, answer(http.StatusOK, `"`+strings.Repeat("a", size-2)+`"`))
		body, err := newTestClient(t, server.URL).do(t.Context(), http.MethodGet, "/", nil, nil, nil)
		if (err == nil) != wantOK || (wantOK && len(body) != size) {
			t.Errorf("%d bytes: got %d bytes, error = %v, want success = %t", size, len(body), err, wantOK)
		}
	}
}
