package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/logging"
)

const (
	// RequestIDHeader is the canonical HTTP correlation header accepted and echoed on responses.
	RequestIDHeader = "X-Request-Id"
	canonicalUUID   = 36
)

// resolveRequestID accepts a caller-provided X-Request-Id only when it is a
// canonical 36-character UUID, preventing accidental credentials (such as API
// keys) or customer PII from entering structured logs, raw_events or River jobs.
func resolveRequestID(r *http.Request) string {
	candidate := strings.TrimSpace(r.Header.Get(RequestIDHeader))
	if len(candidate) == canonicalUUID {
		if parsed, err := uuid.Parse(candidate); err == nil {
			return parsed.String()
		}
	}
	if id, err := uuid.NewV7(); err == nil {
		return id.String()
	}
	return uuid.New().String()
}

func safeRoutePattern(ctx context.Context) string {
	if rctx := chi.RouteContext(ctx); rctx != nil {
		if pattern := rctx.RoutePattern(); pattern != "" {
			return pattern
		}
	}
	return "<unmatched>"
}

func panicSite() string {
	var pcs [16]uintptr
	n := runtime.Callers(2, pcs[:])
	if n == 0 {
		return "unknown"
	}
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		fn := frame.Function
		if fn != "" &&
			!strings.HasPrefix(fn, "runtime.") &&
			!strings.Contains(fn, "requestContextAndLoggingMiddleware") &&
			!strings.HasSuffix(fn, ".panicSite") {
			return fmt.Sprintf("%s@%s:%d", path.Base(fn), path.Base(frame.File), frame.Line)
		}
		if !more {
			break
		}
	}
	return "unknown"
}

func requestContextAndLoggingMiddleware(base *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			reqID := resolveRequestID(r)
			reqLogger := base.With(slog.String("request_id", reqID))

			w.Header().Set(RequestIDHeader, reqID)

			ctx := logging.WithRequestID(r.Context(), reqID)
			ctx = logging.WithLogger(ctx, reqLogger)

			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

			defer func() {
				route := safeRoutePattern(ctx)
				if rvr := recover(); rvr != nil {
					if err, ok := rvr.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(http.ErrAbortHandler)
					}
					reqLogger.ErrorContext(ctx, "http handler panicked",
						slog.String("method", r.Method),
						slog.String("route", route),
						slog.String("panic_type", fmt.Sprintf("%T", rvr)),
						slog.String("panic_site", panicSite()),
					)
					if ww.Status() == 0 {
						writeProblem(ww, reqLogger, http.StatusInternalServerError, "Internal Server Error", "internal server error")
					}
				}

				status := ww.Status()
				if status == 0 {
					status = http.StatusOK
				}

				reqLogger.InfoContext(ctx, "http request completed",
					slog.String("method", r.Method),
					slog.String("route", route),
					slog.Int("status", status),
					slog.Int("bytes", ww.BytesWritten()),
					slog.Duration("duration", time.Since(start)),
				)
			}()

			next.ServeHTTP(ww, r.WithContext(ctx))
		})
	}
}
