// Package api wires the chi HTTP router, Huma OpenAPI 3.1 API and system probes.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/ratelimit"
	"github.com/living-metal/bronze/internal/routing"
	"github.com/living-metal/bronze/internal/sources"
)

const (
	// APITitle is the OpenAPI 3.1 document title.
	APITitle = "Bronze API"
	// APIVersion is the stable OpenAPI specification version.
	APIVersion = "0.3.0"
)

// ReadinessChecker verifies whether required runtime dependencies (PostgreSQL schema,
// role privileges and encryption keyring) are ready to serve traffic.
type ReadinessChecker interface {
	Ready(ctx context.Context) error
}

// ReadinessCheckFunc adapts a function into a ReadinessChecker.
type ReadinessCheckFunc func(ctx context.Context) error

// Ready invokes f(ctx).
func (f ReadinessCheckFunc) Ready(ctx context.Context) error {
	return f(ctx)
}

// Options configures the HTTP API server.
type Options struct {
	Logger              *slog.Logger
	Readiness           ReadinessChecker
	Ingester            Ingester
	Authenticator       KeyAuthenticator
	TenantLimiter       *ratelimit.TenantLimiter
	Keys                access.KeyService
	Sources             sources.Service
	Ledger              ledger.QueryStore
	Routes              routing.Service
	Deliveries          delivery.QueryStore
	Replay              delivery.ReplayService
	MaxIngestBodyBytes  int64
	MaxConcurrentIngest int
	IngestTimeout       time.Duration
}

// Server wraps the chi router and Huma OpenAPI 3.1 instance.
type Server struct {
	Router chi.Router
	Huma   huma.API
}

// HealthOutput is the response schema for GET /healthz.
type HealthOutput struct {
	Body struct {
		Status string `json:"status" example:"ok" doc:"Liveness status indicator"`
	}
}

// ReadyOutput is the response schema for GET /readyz.
type ReadyOutput struct {
	Body struct {
		Status string `json:"status" example:"ready" doc:"Readiness status indicator"`
	}
}

// New constructs the HTTP router and registers Huma OpenAPI 3.1 operations.
func New(opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	r := chi.NewRouter()
	r.Use(requestContextAndLoggingMiddleware(logger))
	r.Use(apiAuthMiddleware(opts.Authenticator, opts.TenantLimiter))

	humaCfg := huma.DefaultConfig(APITitle, APIVersion)
	humaCfg.Info.Description = "Self-hosted financial webhook hub with transactional PostgreSQL intake, tenant RLS isolation and delivery history."
	humaCfg.Transformers = append(humaCfg.Transformers, dropRejectedValues)

	humaAPI := humachi.New(r, humaCfg)

	s := &Server{
		Router: r,
		Huma:   humaAPI,
	}

	s.registerSystemRoutes(opts.Readiness)
	s.registerIngestRoute(opts.Ingester, opts.MaxIngestBodyBytes, opts.MaxConcurrentIngest, opts.IngestTimeout)
	s.registerKeyRoutes(opts.Keys)
	s.registerSourceRoutes(opts.Sources)
	s.registerLedgerRoutes(opts.Ledger)
	s.registerDeliveryRoutes(opts.Routes, opts.Deliveries, opts.Replay)

	return s
}

// dropRejectedValues removes the rejected input that Huma and its JSON parser copy into error responses, because it can hold a secret.
func dropRejectedValues(_ huma.Context, _ string, v any) (any, error) {
	if problem, ok := v.(*huma.ErrorModel); ok {
		for _, detail := range problem.Errors {
			detail.Value = nil
			if problem.Status == http.StatusBadRequest && detail.Location == "body" { // a parser error quotes what it stopped at
				detail.Message = "request body is not valid JSON"
			}
		}
	}
	return v, nil
}

func (s *Server) registerSystemRoutes(readiness ReadinessChecker) {
	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-healthz",
		Method:      http.MethodGet,
		Path:        "/healthz",
		Summary:     "Liveness probe",
		Description: "Reports whether the bronze HTTP process is alive.",
		Tags:        []string{"system"},
	}, func(_ context.Context, _ *struct{}) (*HealthOutput, error) {
		out := &HealthOutput{}
		out.Body.Status = "ok"
		return out, nil
	})

	huma.Register(s.Huma, huma.Operation{
		OperationID: "get-readyz",
		Method:      http.MethodGet,
		Path:        "/readyz",
		Summary:     "Readiness probe",
		Description: "Verifies PostgreSQL connectivity, bronze_app role separation, required schema migrations and encryption keyring before accepting traffic.",
		Tags:        []string{"system"},
		Errors:      []int{http.StatusServiceUnavailable},
	}, func(ctx context.Context, _ *struct{}) (*ReadyOutput, error) {
		if readiness == nil {
			logging.FromContext(ctx).WarnContext(ctx, "readiness check failed: dependencies not configured")
			return nil, huma.Error503ServiceUnavailable("service dependencies are not configured")
		}
		if err := readiness.Ready(ctx); err != nil {
			logging.FromContext(ctx).WarnContext(ctx, "readiness check failed", slog.String("error", err.Error()))
			return nil, huma.Error503ServiceUnavailable("service dependencies are not ready")
		}

		out := &ReadyOutput{}
		out.Body.Status = "ready"
		return out, nil
	})
}

// OpenAPIJSON serializes the Huma OpenAPI 3.1 specification as deterministic,
// pretty-printed JSON with a trailing newline.
func (s *Server) OpenAPIJSON() ([]byte, error) {
	raw, err := json.MarshalIndent(s.Huma.OpenAPI(), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal openapi spec: %w", err)
	}
	return append(raw, '\n'), nil
}

// NewHTTPServer builds an *http.Server with explicit timeouts from cfg and a
// structured slog-backed ErrorLog so net/http internal warnings never bypass JSON logging.
func NewHTTPServer(addr string, handler http.Handler, cfg config.Config, logger *slog.Logger) *http.Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}
