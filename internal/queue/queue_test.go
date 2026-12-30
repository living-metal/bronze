package queue

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/living-metal/bronze/internal/logging"
)

func TestNewWorkers(t *testing.T) {
	t.Parallel()

	if got := (NoopJobArgs{}).Kind(); got != NoopJobKind {
		t.Fatalf("NoopJobArgs.Kind() = %q, want %q", got, NoopJobKind)
	}
	if got := (NormalizeRawEventArgs{}).Kind(); got != NormalizeRawEventKind {
		t.Fatalf("NormalizeRawEventArgs.Kind() = %q, want %q", got, NormalizeRawEventKind)
	}

	workers := NewWorkers(nil, nil)
	if workers == nil {
		t.Fatal("NewWorkers() returned nil")
	}
	if err := (NoopWorker{}).Work(t.Context(), &river.Job[NoopJobArgs]{}); err != nil {
		t.Fatalf("NoopWorker.Work() error = %v", err)
	}
	if err := (NormalizeRawEventWorker{}).Work(t.Context(), &river.Job[NormalizeRawEventArgs]{}); !errors.Is(err, ErrNormalizeHandlerUnconfigured) {
		t.Fatalf("NormalizeRawEventWorker(nil handler).Work() err = %v, want ErrNormalizeHandlerUnconfigured", err)
	}
}

func TestExecuteDeliveryArgs(t *testing.T) {
	t.Parallel()

	if got := (ExecuteDeliveryArgs{}).Kind(); got != "delivery.execute" {
		t.Fatalf("ExecuteDeliveryArgs.Kind() = %q, want delivery.execute", got)
	}
	if got := (ExecuteDeliveryArgs{}).InsertOpts(); got.Queue != "delivery" || got.MaxAttempts != 100 {
		t.Fatalf("ExecuteDeliveryArgs.InsertOpts() = (queue %q, max attempts %d), want (delivery, 100)", got.Queue, got.MaxAttempts)
	}
}

func TestExecuteDeliveryWorker(t *testing.T) {
	t.Parallel()

	job := &river.Job[ExecuteDeliveryArgs]{
		JobRow: &rivertype.JobRow{ID: 42, Attempt: 3},
		Args: ExecuteDeliveryArgs{
			TenantID:    uuid.New(),
			Environment: "test",
			RouteID:     uuid.New(),
			DeliveryID:  uuid.New(),
			RequestID:   "req_017",
		},
	}

	if err := (ExecuteDeliveryWorker{}).Work(t.Context(), job); !errors.Is(err, ErrDeliveryHandlerUnconfigured) {
		t.Fatalf("Work(nil handler) err = %v, want ErrDeliveryHandlerUnconfigured", err)
	}

	var logs bytes.Buffer
	worker := ExecuteDeliveryWorker{
		Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
		Handler: func(ctx context.Context, args ExecuteDeliveryArgs) error {
			if args != job.Args {
				t.Errorf("handler args = %+v, want %+v", args, job.Args)
			}
			if got := logging.RequestIDFromContext(ctx); got != "req_017" {
				t.Errorf("request ID in context = %q, want req_017", got)
			}
			return nil
		},
	}
	if err := worker.Work(t.Context(), job); err != nil {
		t.Fatalf("Work() error = %v", err)
	}
	for _, want := range []string{job.Args.DeliveryID.String(), job.Args.RouteID.String(), `"request_id":"req_017"`, `"river_job_id":42`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("completion log missing %s: %s", want, logs.String())
		}
	}

	logs.Reset()
	worker.Handler = func(context.Context, ExecuteDeliveryArgs) error { return river.JobSnooze(time.Minute) }
	var snooze *rivertype.JobSnoozeError
	if err := worker.Work(t.Context(), job); !errors.As(err, &snooze) {
		t.Fatalf("Work(snooze) err = %v, want JobSnoozeError passed through", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("snoozed job logged completion: %s", logs.String())
	}
}

func TestNewWorkersWithDelivery(t *testing.T) {
	t.Parallel()

	normalize := func(context.Context, NormalizeRawEventArgs) error { return nil }
	deliver := func(context.Context, ExecuteDeliveryArgs) error { return nil }

	// AddWorkerSafely fails only when the kind is already registered.
	if err := river.AddWorkerSafely(NewWorkersWithDelivery(nil, normalize, deliver), ExecuteDeliveryWorker{}); err == nil {
		t.Fatal("ExecuteDeliveryWorker was not registered with a delivery handler")
	}
	if err := river.AddWorkerSafely(NewWorkersWithDelivery(nil, normalize, deliver), NormalizeRawEventWorker{}); err == nil {
		t.Fatal("NormalizeRawEventWorker was not registered with a normalize handler")
	}
	if err := river.AddWorkerSafely(NewWorkersWithDelivery(nil, normalize, nil), ExecuteDeliveryWorker{}); err != nil {
		t.Fatalf("ExecuteDeliveryWorker registered without a delivery handler: %v", err)
	}
	if err := river.AddWorkerSafely(NewWorkers(nil, normalize), ExecuteDeliveryWorker{}); err != nil {
		t.Fatalf("NewWorkers registered ExecuteDeliveryWorker: %v", err)
	}
}

func TestNewInsertOnlyConfig(t *testing.T) {
	t.Parallel()

	cfg := NewInsertOnlyConfig(Config{
		Queues: map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: 10},
		},
	})

	if cfg.Schema != DefaultSchema {
		t.Fatalf("Schema = %q, want %q", cfg.Schema, DefaultSchema)
	}
	if cfg.Queues != nil {
		t.Fatalf("Queues = %#v, want nil for insert-only client", cfg.Queues)
	}
}

func TestNewWorkerConfig(t *testing.T) {
	t.Parallel()

	workers := NewWorkers(nil, nil)
	cfg := NewWorkerConfig(workers, Config{
		Schema:          "custom_river",
		PollOnly:        true,
		SoftStopTimeout: 10 * time.Second,
	})

	if cfg.Schema != "custom_river" {
		t.Fatalf("Schema = %q, want %q", cfg.Schema, "custom_river")
	}
	if !cfg.PollOnly {
		t.Fatal("PollOnly = false, want true")
	}
	if cfg.SoftStopTimeout != 10*time.Second {
		t.Fatalf("SoftStopTimeout = %v, want 10s", cfg.SoftStopTimeout)
	}
	if cfg.Workers != workers {
		t.Fatal("Workers registry was not preserved")
	}
	if !cfg.FetchOnlyKnownKinds {
		t.Fatal("FetchOnlyKnownKinds = false, want true")
	}
	if cfg.FetchCooldown != 5*time.Millisecond {
		t.Fatalf("FetchCooldown = %v, want 5ms", cfg.FetchCooldown)
	}
	if cfg.JobTimeout != DefaultJobTimeout || cfg.RescueStuckJobsAfter != DefaultRescueStuckJobsAfter {
		t.Fatalf("timeouts = (%v, %v), want (%v, %v)", cfg.JobTimeout, cfg.RescueStuckJobsAfter, DefaultJobTimeout, DefaultRescueStuckJobsAfter)
	}
	if len(cfg.Queues) != 2 || cfg.Queues[river.QueueDefault].MaxWorkers != 24 || cfg.Queues[QueueDelivery].MaxWorkers != 20 {
		t.Fatalf("Queues = %#v, want default=24 and delivery=20", cfg.Queues)
	}
	custom := NewWorkerConfig(workers, Config{Queues: map[string]river.QueueConfig{QueueDelivery: {MaxWorkers: 3}}})
	if len(custom.Queues) != 1 || custom.Queues[QueueDelivery].MaxWorkers != 3 {
		t.Fatalf("Queues = %#v, want only the configured delivery=3", custom.Queues)
	}
	if cfg.ReindexerIndexNames == nil || len(cfg.ReindexerIndexNames) != 0 {
		t.Fatalf("ReindexerIndexNames = %#v, want non-nil empty slice", cfg.ReindexerIndexNames)
	}
}

func TestClientValidation(t *testing.T) {
	t.Parallel()

	if _, err := NewInsertOnlyClient(nil, Config{}); err == nil {
		t.Fatal("expected error for nil pool in NewInsertOnlyClient")
	}
	if _, err := NewWorkerClient(nil, NewWorkers(nil, nil), Config{}); err == nil {
		t.Fatal("expected error for nil pool in NewWorkerClient")
	}
}
