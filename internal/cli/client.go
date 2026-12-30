package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
)

const (
	defaultAPIURL    = "http://localhost:8080"
	apiTimeout       = 30 * time.Second
	maxResponseBytes = 16 << 20
	maxRetries       = 5
)

// errOutcomeUnknown marks a failed write that the server may still have carried out.
var errOutcomeUnknown = errors.New("the change may have been applied")

// apiError is an answer other than success. Problems are "location: message".
type apiError struct {
	Status   int
	Detail   string
	Problems []string
}

func (e *apiError) Error() string {
	text := fmt.Sprintf("the server answered HTTP %d", e.Status)
	if e.Detail != "" {
		text += ": " + safeText(e.Detail)
	}
	for _, problem := range e.Problems {
		text += "\n  " + safeText(problem)
	}
	return text
}

// safeError makes a transport error printable: a TLS host-name error repeats the certificate's names as they are.
type safeError struct{ cause error }

// pgx puts each address that it tried on its own indented line.
var joinLines = strings.NewReplacer("\n\t", " ", "\n", " ")

func (e safeError) Error() string { return safeText(joinLines.Replace(e.cause.Error())) }
func (e safeError) Unwrap() error { return e.cause }

// apiClient calls the Bronze API with the operator's key.
type apiClient struct {
	base string // BRONZE_API_URL without a trailing slash
	key  string
	env  db.Environment
	http *http.Client
	wait func(ctx context.Context, d time.Duration) error
}

// newAPIClient reads BRONZE_API_URL and BRONZE_API_KEY. Its errors never repeat either value, because both can hold a credential.
func newAPIClient(lookupEnv func(string) (string, bool), stderr io.Writer) (*apiClient, error) {
	key, _ := lookupEnv("BRONZE_API_KEY")
	if key == "" {
		return nil, errors.New("BRONZE_API_KEY is required")
	}
	prefix, err := crypto.ParseAPIKeyPrefix(key)
	if err != nil {
		return nil, fmt.Errorf("BRONZE_API_KEY: %w", err)
	}
	env := db.EnvSandbox
	if strings.HasPrefix(prefix, "brz_live_") {
		env = db.EnvLive
	}

	rawURL, _ := lookupEnv("BRONZE_API_URL")
	if rawURL == "" {
		rawURL = defaultAPIURL
	}
	base, err := url.Parse(rawURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" ||
		base.User != nil || strings.ContainsAny(rawURL, "?#") {
		return nil, errors.New("BRONZE_API_URL must be an http or https address without credentials, a query or a fragment")
	}
	if host := base.Hostname(); base.Scheme == "http" && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
		if _, err := fmt.Fprintln(stderr, "warning: BRONZE_API_URL uses plain HTTP, so the API key is sent unencrypted. Use https."); err != nil {
			return nil, err
		}
	}

	return &apiClient{
		base: strings.TrimRight(base.String(), "/"),
		key:  key,
		env:  env,
		http: &http.Client{
			Timeout:   apiTimeout,
			Transport: &http.Transport{Proxy: nil}, // a proxy from the environment would receive the key
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		wait: waitFor,
	}, nil
}

// publicURL joins BRONZE_API_URL and path.
func (c *apiClient) publicURL(path string) string {
	return c.base + path
}

// do sends in as JSON, decodes the answer into out and returns it as received. Either may be nil.
// It retries only HTTP 429. A failed write whose effect is not known is an errOutcomeUnknown.
func (c *apiClient) do(ctx context.Context, method, path string, query url.Values, in, out any) (json.RawMessage, error) {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return nil, fmt.Errorf("encode request: %w", err)
		}
	}
	if out == nil {
		out = new(json.RawMessage)
	}
	target := c.publicURL(path)
	if len(query) > 0 {
		target += "?" + query.Encode()
	}

	for retries := 0; ; retries++ {
		body, retryAfter, err := c.send(ctx, method, target, payload, out)
		if retryAfter == 0 || retries == maxRetries {
			return body, err
		}
		if err := c.wait(ctx, retryAfter); err != nil {
			return nil, fmt.Errorf("wait for the rate limit: %w", err)
		}
	}
}

// send makes one attempt. retryAfter is set only when the server answered 429.
func (c *apiClient) send(ctx context.Context, method, target string, payload []byte, out any) (body json.RawMessage, retryAfter time.Duration, err error) {
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	uncertain := func(cause error) error {
		if method == http.MethodGet {
			return cause
		}
		return fmt.Errorf("%w: %w", errOutcomeUnknown, cause)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		err = safeError{err}
		if connected.Load() {
			err = uncertain(err)
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))

	switch status := resp.StatusCode; {
	case status >= 200 && status < 300:
		switch {
		case readErr != nil:
			return nil, 0, uncertain(fmt.Errorf("read the server's answer: %w", safeError{readErr}))
		case len(body) > maxResponseBytes:
			return nil, 0, uncertain(errors.New("the server's answer is larger than 16 MiB"))
		case json.Unmarshal(body, out) != nil: // the parser's message can quote a one-time secret
			return nil, 0, uncertain(errors.New("the server's answer is not the expected JSON"))
		}
		return body, 0, nil
	case status >= 300 && status < 400:
		return nil, 0, &apiError{Status: status, Detail: "it redirects to another address. Change BRONZE_API_URL to that address"}
	case status == http.StatusTooManyRequests:
		return nil, retryDelay(resp.Header.Get("Retry-After")), problemError(status, body)
	case status >= 400 && status < 500:
		return nil, 0, problemError(status, body)
	default:
		// A proxy can answer 5xx after Bronze has committed the change.
		return nil, 0, uncertain(problemError(status, body))
	}
}

// problemError reads an RFC 9457 problem. It never shows rejected values or a body that is not a problem.
func problemError(status int, body []byte) *apiError {
	var problem struct {
		Detail string
		Errors []struct{ Location, Message string }
	}
	result := &apiError{Status: status}
	if json.Unmarshal(body, &problem) != nil {
		return result
	}
	result.Detail = problem.Detail
	for _, e := range problem.Errors {
		if e.Location != "" {
			e.Message = e.Location + ": " + e.Message
		}
		result.Problems = append(result.Problems, e.Message)
	}
	return result
}

// retryDelay reads a Retry-After header in seconds and holds it between 1 and 60.
func retryDelay(header string) time.Duration {
	seconds, err := strconv.Atoi(header)
	if err != nil {
		seconds = 1
	}
	return time.Duration(min(max(seconds, 1), 60)) * time.Second
}

func waitFor(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
