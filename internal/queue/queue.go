// Package queue configures River transactional Postgres queue clients and workers.
package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

const (
	// DefaultSchema is the isolated Postgres schema used by River tables.
	DefaultSchema = "river"
	// DefaultQueueMaxWorkers is the baseline concurrency for the default worker queue.
	// With DefaultFetchCooldown (5 ms), fetching caps this queue at 4,800 jobs/s per process;
	// job duration and the database pool usually set a lower limit.
	DefaultQueueMaxWorkers = 24
	// DefaultDeliveryQueueMaxWorkers is the baseline concurrency for QueueDelivery. Both queues
	// share one database pool, so their sum must leave connections free for River itself.
	DefaultDeliveryQueueMaxWorkers = 20
	// DefaultFetchCooldown caps minimum spacing between River job fetches so one worker
	// process is not artificially bottlenecked at River's 100 ms default.
	DefaultFetchCooldown = 5 * time.Millisecond
	// DefaultJobTimeout bounds individual River job execution time.
	DefaultJobTimeout = 1 * time.Minute
	// DefaultRescueStuckJobsAfter bounds how long a job from a hard-crashed worker remains
	// stuck in running state before River rescues it for retry.
	DefaultRescueStuckJobsAfter = 5 * time.Minute
)

// NoopJobKind is the stable persisted River job kind for system health/noop jobs.
// Never rename persisted JobArgs.Kind() values once deployed.
const NoopJobKind = "system.noop"

// NoopJobArgs is a minimal system job registered by default so bronze worker can
// boot cleanly prior to domain workers being wired in subsequent milestones.
type NoopJobArgs struct{}

// Kind implements river.JobArgs.
func (NoopJobArgs) Kind() string {
	return NoopJobKind
}

// NoopWorker executes NoopJobArgs jobs as a clean no-op.
type NoopWorker struct {
	river.WorkerDefaults[NoopJobArgs]
}

// Work completes a NoopJobArgs job without side effects.
func (NoopWorker) Work(_ context.Context, _ *river.Job[NoopJobArgs]) error {
	return nil
}

// NewWorkers builds a River Workers bundle with the given slog.Logger.
// NormalizeRawEventWorker is registered only when normalizeHandler is non-nil so
// production workers never acknowledge unimplemented normalization jobs as completed.
func NewWorkers(logger *slog.Logger, normalizeHandler func(ctx context.Context, args NormalizeRawEventArgs) error) *river.Workers {
	return NewWorkersWithDelivery(logger, normalizeHandler, nil)
}

// NewWorkersWithDelivery is NewWorkers plus ExecuteDeliveryWorker, which is likewise
// registered only when deliveryHandler is non-nil.
func NewWorkersWithDelivery(
	logger *slog.Logger,
	normalizeHandler func(ctx context.Context, args NormalizeRawEventArgs) error,
	deliveryHandler func(ctx context.Context, args ExecuteDeliveryArgs) error,
) *river.Workers {
	workers := river.NewWorkers()
	river.AddWorker(workers, NoopWorker{})
	if normalizeHandler != nil {
		river.AddWorker(workers, NormalizeRawEventWorker{
			Logger:  logger,
			Handler: normalizeHandler,
		})
	}
	if deliveryHandler != nil {
		river.AddWorker(workers, ExecuteDeliveryWorker{
			Logger:  logger,
			Handler: deliveryHandler,
		})
	}
	return workers
}

// Config controls River client creation for insert-only API nodes and worker nodes.
type Config struct {
	Schema                 string
	Logger                 *slog.Logger
	PollOnly               bool
	LeaderElectionDisabled bool
	FetchCooldown          time.Duration
	FetchPollInterval      time.Duration
	JobTimeout             time.Duration
	RescueStuckJobsAfter   time.Duration
	SoftStopTimeout        time.Duration
	Queues                 map[string]river.QueueConfig
}

// NewInsertOnlyConfig builds a River config for bronze serve (Queues: nil),
// ensuring no LISTEN connection is opened so API nodes stay PgBouncer-safe.
func NewInsertOnlyConfig(cfg Config) *river.Config {
	return &river.Config{
		Logger: cfg.Logger,
		Schema: normalizeSchema(cfg.Schema),
		Queues: nil,
	}
}

// NewWorkerConfig builds a River config for bronze worker with FetchOnlyKnownKinds
// enabled so partial worker registries leave unregistered job kinds durably available.
func NewWorkerConfig(workers *river.Workers, cfg Config) *river.Config {
	queues := cfg.Queues
	if len(queues) == 0 {
		queues = map[string]river.QueueConfig{
			river.QueueDefault: {MaxWorkers: DefaultQueueMaxWorkers},
			QueueDelivery:      {MaxWorkers: DefaultDeliveryQueueMaxWorkers},
		}
	}

	fetchCooldown := cfg.FetchCooldown
	if fetchCooldown <= 0 {
		fetchCooldown = DefaultFetchCooldown
	}
	jobTimeout := cfg.JobTimeout
	if jobTimeout <= 0 {
		jobTimeout = DefaultJobTimeout
	}
	rescueAfter := cfg.RescueStuckJobsAfter
	if rescueAfter <= 0 {
		rescueAfter = DefaultRescueStuckJobsAfter
	}

	return &river.Config{
		Logger:                 cfg.Logger,
		Schema:                 normalizeSchema(cfg.Schema),
		PollOnly:               cfg.PollOnly,
		LeaderElectionDisabled: cfg.LeaderElectionDisabled,
		FetchOnlyKnownKinds:    true,
		FetchCooldown:          fetchCooldown,
		FetchPollInterval:      cfg.FetchPollInterval,
		JobTimeout:             jobTimeout,
		RescueStuckJobsAfter:   rescueAfter,
		SoftStopTimeout:        cfg.SoftStopTimeout,
		Queues:                 queues,
		Workers:                workers,
		// Workers run as bronze_app, but REINDEX requires the index owner (bronze_migrator).
		// Empty disables reindexing; nil would restore River's default index list.
		ReindexerIndexNames: []string{},
	}
}

// NewInsertOnlyClient creates an insert-only River client backed by pgx/v5.
func NewInsertOnlyClient(pool *pgxpool.Pool, cfg Config) (*river.Client[pgx.Tx], error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}

	client, err := river.NewClient(riverpgxv5.New(pool), NewInsertOnlyConfig(cfg))
	if err != nil {
		return nil, fmt.Errorf("create insert-only river client: %w", err)
	}
	return client, nil
}

// NewWorkerClient creates a River worker client backed by pgx/v5.
func NewWorkerClient(pool *pgxpool.Pool, workers *river.Workers, cfg Config) (*river.Client[pgx.Tx], error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if workers == nil {
		return nil, errors.New("river workers registry must not be nil")
	}

	client, err := river.NewClient(riverpgxv5.New(pool), NewWorkerConfig(workers, cfg))
	if err != nil {
		return nil, fmt.Errorf("create worker river client: %w", err)
	}
	return client, nil
}

func normalizeSchema(schema string) string {
	s := strings.TrimSpace(schema)
	if s == "" {
		return DefaultSchema
	}
	return s
}
