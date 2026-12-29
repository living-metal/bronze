package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/riverqueue/river"
	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/buildinfo"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/queue"
)

const (
	hardStopGraceTimeout    = 5 * time.Second
	minWorkerShutdownBudget = 100 * time.Millisecond
)

func computeWorkerShutdownBudgets(total time.Duration) (softTimeout, hardBudget time.Duration) {
	if total <= 0 {
		total = 15 * time.Second
	}
	if total > hardStopGraceTimeout {
		return total - hardStopGraceTimeout, hardStopGraceTimeout
	}
	hardBudget = max(total/4, minWorkerShutdownBudget)
	softTimeout = max(total-hardBudget, minWorkerShutdownBudget)
	return softTimeout, hardBudget
}

func newWorkerCmd(rootOpts *rootOptions) *cobra.Command {
	var pollOnly bool

	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Start the bronze River background worker process",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("poll-only") {
				cfg.RiverPollOnly = pollOnly
			}
			if cfg.DatabaseURL.IsEmpty() {
				return errors.New("BRONZE_DATABASE_URL is required to run bronze worker")
			}
			slog.SetDefault(logger)

			if cfg.DBSimpleProtocol && !cfg.RiverPollOnly {
				logger.Warn("BRONZE_DB_SIMPLE_PROTOCOL=true with BRONZE_RIVER_POLL_ONLY=false may fail behind transaction poolers; consider --poll-only")
			}

			parentCtx := cmd.Context()
			sigCtx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(sigCtx, db.PoolConfig{
				DatabaseURL:    cfg.DatabaseURL,
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       cfg.DBMaxConns,
				MinConns:       cfg.DBMinConns,
			})
			if err != nil {
				return fmt.Errorf("connect database: %w", err)
			}
			defer pool.Close()

			if roleErr := db.VerifyAppRole(sigCtx, pool); roleErr != nil {
				return fmt.Errorf("verify database role: %w", roleErr)
			}

			registry, err := ingest.NewBuiltinRegistry()
			if err != nil {
				return fmt.Errorf("init adapter registry: %w", err)
			}

			normalizer, err := ledger.NewNormalizer(pool, registry)
			if err != nil {
				return fmt.Errorf("init ledger normalizer: %w", err)
			}

			softStopTimeout, hardBudget := computeWorkerShutdownBudgets(cfg.ShutdownTimeout)

			workers := queue.NewWorkers(logger, normalizer.NormalizeRawEvent)

			client, err := queue.NewWorkerClient(pool, workers, queue.Config{
				Schema:               cfg.RiverSchema,
				Logger:               logger,
				PollOnly:             cfg.RiverPollOnly,
				FetchCooldown:        cfg.WorkerFetchCooldown,
				JobTimeout:           cfg.WorkerJobTimeout,
				RescueStuckJobsAfter: cfg.WorkerRescueAfter,
				SoftStopTimeout:      softStopTimeout,
				Queues: map[string]river.QueueConfig{
					river.QueueDefault: {MaxWorkers: cfg.WorkerMaxWorkers},
				},
			})
			if err != nil {
				return fmt.Errorf("init river worker client: %w", err)
			}

			logger.Info("starting bronze worker",
				slog.String("version", buildinfo.Version),
				slog.String("river_schema", cfg.RiverSchema),
				slog.Bool("poll_only", cfg.RiverPollOnly),
				slog.Int("max_workers", cfg.WorkerMaxWorkers),
				slog.Duration("fetch_cooldown", cfg.WorkerFetchCooldown),
			)

			if err := client.Start(parentCtx); err != nil {
				return fmt.Errorf("start river worker: %w", err)
			}

			<-sigCtx.Done()
			stop()
			logger.Info("stopping bronze worker")

			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), cfg.ShutdownTimeout)
			defer cancel()

			if err := client.Stop(stopCtx); err != nil {
				hardCtx, hardCancel := context.WithTimeout(context.WithoutCancel(parentCtx), hardBudget)
				defer hardCancel()
				if hardErr := client.StopAndCancel(hardCtx); hardErr != nil {
					return fmt.Errorf("stop river worker (%w); force stop failed: %w", err, hardErr)
				}
				return fmt.Errorf("graceful stop river worker timed out: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&pollOnly, "poll-only", false, "Disable PostgreSQL LISTEN/NOTIFY for PgBouncer transaction poolers")
	return cmd
}
