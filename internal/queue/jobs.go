package queue

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/living-metal/bronze/internal/logging"
)

// NormalizeRawEventKind is the stable persisted River job kind for raw webhook normalization.
// Never rename persisted JobArgs.Kind() values once deployed.
const NormalizeRawEventKind = "ingest.normalize_raw_event"

// ExecuteDeliveryKind is the stable persisted River job kind for outbound delivery execution.
// Never rename persisted JobArgs.Kind() values once deployed.
const ExecuteDeliveryKind = "delivery.execute"

// QueueDelivery is the River queue for outbound deliveries, kept apart from river.QueueDefault
// so slow receivers cannot take worker slots from normalization.
const QueueDelivery = "delivery"

// executeDeliveryMaxAttempts keeps River's retry ceiling above every per-route
// max_attempts, so crash rescues cannot discard a job before Bronze decides its outcome.
const executeDeliveryMaxAttempts = 100

// ErrNormalizeHandlerUnconfigured indicates a NormalizeRawEventWorker was invoked
// without a configured processing handler and refuses to silently discard the job.
var ErrNormalizeHandlerUnconfigured = errors.New("normalize raw event handler is not configured")

// ErrDeliveryHandlerUnconfigured indicates an ExecuteDeliveryWorker was invoked
// without a configured delivery handler and refuses to silently discard the job.
var ErrDeliveryHandlerUnconfigured = errors.New("execute delivery handler is not configured")

// NormalizeRawEventArgs identifies a persisted raw_events row ready for
// canonical financial normalization and projection.
type NormalizeRawEventArgs struct {
	TenantID          uuid.UUID `json:"tenant_id"`
	Environment       string    `json:"environment"`
	SourceID          uuid.UUID `json:"source_id"`
	RawEventID        uuid.UUID `json:"raw_event_id"`
	RawEventCreatedAt time.Time `json:"raw_event_created_at"`
	Provider          string    `json:"provider"`
	RequestID         string    `json:"request_id,omitempty"`
}

// Kind implements river.JobArgs.
func (NormalizeRawEventArgs) Kind() string {
	return NormalizeRawEventKind
}

// NormalizeRawEventWorker executes raw webhook normalization via a required Handler.
type NormalizeRawEventWorker struct {
	river.WorkerDefaults[NormalizeRawEventArgs]
	Logger  *slog.Logger
	Handler func(ctx context.Context, args NormalizeRawEventArgs) error
}

// Work processes a durably queued raw event with structured trace logging.
// Refuses to acknowledge completion when Handler is nil so queued events are never silently dropped.
func (w NormalizeRawEventWorker) Work(ctx context.Context, job *river.Job[NormalizeRawEventArgs]) error {
	if w.Handler == nil {
		return ErrNormalizeHandlerUnconfigured
	}

	args := job.Args
	ctx, logger := withJobLogger(ctx, w.Logger, args.RequestID)

	if err := w.Handler(ctx, args); err != nil {
		return err
	}

	logger.InfoContext(ctx, "normalization job processed",
		slog.String("tenant_id", args.TenantID.String()),
		slog.String("environment", args.Environment),
		slog.String("source_id", args.SourceID.String()),
		slog.String("raw_event_id", args.RawEventID.String()),
		slog.Time("raw_event_created_at", args.RawEventCreatedAt),
		slog.String("provider", args.Provider),
		slog.Int64("river_job_id", job.ID),
		slog.Int("attempt", job.Attempt),
	)
	return nil
}

// ExecuteDeliveryArgs identifies a planned delivery ready for one outbound attempt.
type ExecuteDeliveryArgs struct {
	TenantID    uuid.UUID `json:"tenant_id"`
	Environment string    `json:"environment"`
	RouteID     uuid.UUID `json:"route_id"`
	DeliveryID  uuid.UUID `json:"delivery_id"`
	RequestID   string    `json:"request_id,omitempty"`
}

var _ river.JobArgsWithInsertOpts = ExecuteDeliveryArgs{}

// Kind implements river.JobArgs.
func (ExecuteDeliveryArgs) Kind() string {
	return ExecuteDeliveryKind
}

// InsertOpts implements river.JobArgsWithInsertOpts.
func (ExecuteDeliveryArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueDelivery, MaxAttempts: executeDeliveryMaxAttempts}
}

// ExecuteDeliveryWorker executes outbound deliveries via a required Handler.
type ExecuteDeliveryWorker struct {
	river.WorkerDefaults[ExecuteDeliveryArgs]
	Logger  *slog.Logger
	Handler func(ctx context.Context, args ExecuteDeliveryArgs) error
}

// Timeout gives delivery attempts headroom beyond the 60 s maximum per-route HTTP timeout
// so attempt persistence and DLQ escalation still commit cleanly after a slow receiver times out.
func (ExecuteDeliveryWorker) Timeout(_ *river.Job[ExecuteDeliveryArgs]) time.Duration {
	return 90 * time.Second
}

// Work processes a durably queued delivery with structured trace logging.
// Refuses to acknowledge completion when Handler is nil so planned deliveries are never silently dropped.
func (w ExecuteDeliveryWorker) Work(ctx context.Context, job *river.Job[ExecuteDeliveryArgs]) error {
	if w.Handler == nil {
		return ErrDeliveryHandlerUnconfigured
	}

	args := job.Args
	ctx, logger := withJobLogger(ctx, w.Logger, args.RequestID)

	if err := w.Handler(ctx, args); err != nil {
		return err
	}

	// The job finishing says nothing about the receiver: a dead-lettered delivery also ends here.
	logger.InfoContext(ctx, "delivery job processed",
		slog.String("tenant_id", args.TenantID.String()),
		slog.String("environment", args.Environment),
		slog.String("route_id", args.RouteID.String()),
		slog.String("delivery_id", args.DeliveryID.String()),
		slog.Int64("river_job_id", job.ID),
		slog.Int("attempt", job.Attempt),
	)
	return nil
}

// withJobLogger attaches the worker logger and originating request ID to a job context.
func withJobLogger(ctx context.Context, logger *slog.Logger, requestID string) (context.Context, *slog.Logger) {
	if logger == nil {
		logger = logging.FromContext(ctx)
	}
	if requestID != "" {
		ctx = logging.WithRequestID(ctx, requestID)
		logger = logger.With(slog.String("request_id", requestID))
	}
	return logging.WithLogger(ctx, logger), logger
}
