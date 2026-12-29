package queue

import (
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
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
	if q, ok := cfg.Queues[river.QueueDefault]; !ok || q.MaxWorkers != 32 {
		t.Fatalf("default queue config = (%#v, %v), want MaxWorkers=32", q, ok)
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
