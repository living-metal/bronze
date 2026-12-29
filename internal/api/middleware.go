package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/logging"
)

const (
	// RequestIDHeader is the canonical HTTP correlation header accepted and echoed on responses.
	RequestIDHeader = "X-Request-Id"
	maxRequestIDLen = 128
)

func isValidRequestID(s string) bool {
	if s == "" || len(s) > maxRequestIDLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isSafePunct := c == '-' || c == '_' || c == '.' || c == ':' || c == '/'
		if !isAlphaNum && !isSafePunct {
			return false
		}
	}
	return true
}

func resolveRequestID(r *http.Request) string {
	candidate := strings.TrimSpace(r.Header.Get(RequestIDHeader))
	if isValidRequestID(candidate) {
		return candidate
	}
	if id, err := uuid.NewV7(); err == nil {
		return id.String()
	}
	return uuid.New().String()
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
				if rvr := recover(); rvr != nil {
					if err, ok := rvr.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(http.ErrAbortHandler)
					}
					reqLogger.ErrorContext(ctx, "http handler panicked",
						slog.String("method", r.Method),
						slog.String("path", r.URL.Path),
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
					slog.String("path", r.URL.Path),
					slog.Int("status", status),
					slog.Int("bytes", ww.BytesWritten()),
					slog.Duration("duration", time.Since(start)),
				)
			}()

			next.ServeHTTP(ww, r.WithContext(ctx))
		})
	}
}
