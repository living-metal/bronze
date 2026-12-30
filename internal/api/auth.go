package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/ratelimit"
)

// ErrUnauthorized indicates missing, malformed, unknown, revoked, expired or mismatched API key credentials.
var ErrUnauthorized = errors.New("unauthorized")

type authenticatedAPIKeyContextKey struct{}

// KeyAuthenticator verifies bearer API key credentials and resolves their tenant/environment/scope context.
type KeyAuthenticator interface {
	Authenticate(ctx context.Context, rawToken string) (db.AuthenticatedAPIKey, error)
}

// PostgresKeyAuthenticator resolves API keys through the narrow SECURITY DEFINER
// public.authenticate_api_key(TEXT) lookup function and verifies keyed HMAC-SHA-256 digests in constant time.
type PostgresKeyAuthenticator struct {
	querier db.RowQuerier
	now     func() time.Time
}

// NewPostgresKeyAuthenticator constructs an API key authenticator backed by Postgres.
func NewPostgresKeyAuthenticator(q db.RowQuerier) (*PostgresKeyAuthenticator, error) {
	if q == nil {
		return nil, errors.New("row querier must not be nil")
	}
	return &PostgresKeyAuthenticator{
		querier: q,
		now:     time.Now,
	}, nil
}

// Authenticate validates rawToken format, looks up active key metadata by public prefix,
// checks expiration and verifies the keyed HMAC-SHA-256 digest in constant time.
func (a *PostgresKeyAuthenticator) Authenticate(ctx context.Context, rawToken string) (db.AuthenticatedAPIKey, error) {
	prefix, err := crypto.ParseAPIKeyPrefix(rawToken)
	if err != nil {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}

	authed, err := db.AuthenticateAPIKey(ctx, a.querier, prefix)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return db.AuthenticatedAPIKey{}, ErrUnauthorized
		}
		return db.AuthenticatedAPIKey{}, fmt.Errorf("authenticate api key lookup: %w", err)
	}

	now := a.now().UTC()
	if authed.ExpiresAt != nil && !authed.ExpiresAt.After(now) {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}

	candidateHash := crypto.HashAPIKey(authed.KeySalt, rawToken)
	if !authed.VerifyHash(candidateHash) {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}

	return authed, nil
}

func withAuthenticatedAPIKey(ctx context.Context, key db.AuthenticatedAPIKey) context.Context {
	return context.WithValue(ctx, authenticatedAPIKeyContextKey{}, key)
}

// AuthenticatedAPIKeyFromContext retrieves the authenticated API key attached to ctx, if present.
func AuthenticatedAPIKeyFromContext(ctx context.Context) (db.AuthenticatedAPIKey, bool) {
	key, ok := ctx.Value(authenticatedAPIKeyContextKey{}).(db.AuthenticatedAPIKey)
	return key, ok
}

// requiredScopeForAPIRequest returns the scope a request needs. An empty scope means the path is public.
// explicit is false when no rule names the path, in which case scope is admin.
func requiredScopeForAPIRequest(method, path string) (scope string, explicit bool) {
	if path != "/v1" && !strings.HasPrefix(path, "/v1/") {
		return "", true
	}

	isReadMethod := method == http.MethodGet || method == http.MethodHead
	resource, rest, _ := strings.Cut(strings.TrimPrefix(path, "/v1/"), "/")
	switch resource {
	case "ingest":
		if method == http.MethodPost && rest != "" && !strings.Contains(rest, "/") {
			return "", true
		}
	case "api-keys":
		return db.ScopeAdmin, true
	case "dlq":
		if isReadMethod {
			return db.ScopeRead, true
		}
		return db.ScopeReplay, true
	case "deliveries", "events", "observations", "routes", "sources", "transactions":
		if isReadMethod {
			return db.ScopeRead, true
		}
		return db.ScopeAdmin, true
	}
	return db.ScopeAdmin, false
}

// findsOrRevokesKeys reports whether r lists the API keys or revokes one.
func findsOrRevokesKeys(r *http.Request) bool {
	if r.Method == http.MethodGet {
		return r.URL.Path == "/v1/api-keys"
	}
	id, isRevoke := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v1/api-keys/"), "/revoke")
	return r.Method == http.MethodPost && isRevoke && id != "" && !strings.Contains(id, "/")
}

// apiAuthMiddleware enforces Bearer API key authentication, the tenant rate limit and endpoint-required
// scopes on every /v1 path except webhook ingestion, before Huma parses or validates inputs.
// The limit never stops an admin from finding and revoking a key, because a leaked one may be using it up.
func apiAuthMiddleware(auth KeyAuthenticator, limiter *ratelimit.TenantLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requiredScope, _ := requiredScopeForAPIRequest(r.Method, r.URL.Path)
			if requiredScope == "" {
				next.ServeHTTP(w, r)
				return
			}

			ctx := r.Context()
			logger := logging.FromContext(ctx)

			if auth == nil {
				writeProblem(w, logger, http.StatusServiceUnavailable, "Service Unavailable", "api authentication is not configured")
				return
			}

			token, ok := parseBearerToken(r.Header.Get("Authorization"))
			if !ok {
				w.Header().Set("WWW-Authenticate", `Bearer realm="bronze"`)
				writeProblem(w, logger, http.StatusUnauthorized, "Unauthorized", "missing or malformed Authorization bearer token")
				return
			}

			authed, err := auth.Authenticate(ctx, token)
			if err != nil {
				if errors.Is(err, ErrUnauthorized) {
					w.Header().Set("WWW-Authenticate", `Bearer realm="bronze"`)
					writeProblem(w, logger, http.StatusUnauthorized, "Unauthorized", "invalid or expired api key")
					return
				}
				logger.ErrorContext(ctx, "api key authentication lookup failed", slog.String("error", err.Error()))
				writeProblem(w, logger, http.StatusInternalServerError, "Internal Server Error", "failed to authenticate request")
				return
			}

			if !authed.HasScope(db.ScopeAdmin) || !findsOrRevokesKeys(r) {
				if retryAfter, allowed := limiter.Allow(authed.TenantContext(), time.Now()); !allowed {
					w.Header().Set("Retry-After", ratelimit.RetryAfterSeconds(retryAfter))
					writeProblem(w, logger, http.StatusTooManyRequests, "Too Many Requests", "tenant api rate limit exceeded")
					return
				}
			}

			if !authed.HasScope(requiredScope) {
				writeProblem(w, logger, http.StatusForbidden, "Forbidden", fmt.Sprintf("api key lacks required scope %q", requiredScope))
				return
			}

			next.ServeHTTP(w, r.WithContext(withAuthenticatedAPIKey(ctx, authed)))
		})
	}
}

func parseBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) <= len("Bearer ") {
		return "", false
	}
	if !strings.EqualFold(trimmed[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(trimmed[len("Bearer "):])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}
