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
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/queue"
)

const (
	hardStopGraceTimeout    = 5 * time.Second
	minWorkerShutdownBudget = 100 * time.Millisecond
)

// computeDeliverySlotCaps caps one route at half of the delivery worker slots and one tenant
// across all its routes at three-quarters. Leaving the tenant cap above the route cap keeps one
// slow route from starving its tenant's healthy routes while still reserving slots for other
// tenants.
func computeDeliverySlotCaps(deliveryMaxWorkers int) (perRoute, perTenant int) {
	perRoute = max(1, deliveryMaxWorkers/2)
	perTenant = max(perRoute, deliveryMaxWorkers*3/4)
	return perRoute, perTenant
}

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

			riverInsertClient, err := queue.NewInsertOnlyClient(pool, queue.Config{
				Schema: cfg.RiverSchema,
				Logger: logger,
			})
			if err != nil {
				return fmt.Errorf("init river insert client: %w", err)
			}

			planner, err := delivery.NewPlanner(riverInsertClient)
			if err != nil {
				return fmt.Errorf("init delivery planner: %w", err)
			}

			normalizer, err := ledger.NewNormalizer(pool, registry, ledger.WithDeliveryPlanner(planner))
			if err != nil {
				return fmt.Errorf("init ledger normalizer: %w", err)
			}

			queues := map[string]river.QueueConfig{
				river.QueueDefault: {MaxWorkers: cfg.WorkerMaxWorkers},
			}

			// A nil handler leaves delivery jobs queued for a worker that has the key.
			var deliveryHandler func(context.Context, queue.ExecuteDeliveryArgs) error
			if !cfg.EncryptionKey.IsEmpty() {
				keyring, krErr := crypto.NewKeyringFromConfig(
					cfg.EncryptionKeyVersion,
					cfg.EncryptionKey.Value(),
					cfg.PreviousEncryptionKeys.Value(),
				)
				if krErr != nil {
					return fmt.Errorf("init encryption keyring: %w", krErr)
				}

				var breaker delivery.BreakerStore = delivery.NewMemoryBreakerStore()
				if cfg.DeliveryBreakerStore == "postgres" {
					breaker, err = delivery.NewPostgresBreakerStore(pool, 0)
					if err != nil {
						return fmt.Errorf("init delivery breaker store: %w", err)
					}
				}

				perRouteCap, perTenantCap := computeDeliverySlotCaps(cfg.WorkerDeliveryMaxWorkers)
				deliveryWorker, dwErr := delivery.NewWorker(pool, keyring, delivery.WorkerOptions{
					Breaker:             breaker,
					BaseBackoff:         cfg.DeliveryBaseBackoff,
					MaxBackoff:          cfg.DeliveryMaxBackoff,
					MaxResponseBytes:    cfg.DeliveryMaxResponseBytes,
					MaxCircuitDeferrals: cfg.DeliveryMaxCircuitDeferrals,
					DeferralMaxJitter:   cfg.DeliveryDeferralMaxJitter,
					// WorkerOptions reads a zero jitter as unset, but an explicit 0s means none.
					DisableDeferralJitter:   cfg.DeliveryDeferralMaxJitter == 0,
					PerRouteConcurrencyCap:  perRouteCap,
					PerTenantConcurrencyCap: perTenantCap,
				})
				if dwErr != nil {
					return fmt.Errorf("init delivery worker: %w", dwErr)
				}
				deliveryHandler = deliveryWorker.ExecuteDelivery
				queues[queue.QueueDelivery] = river.QueueConfig{MaxWorkers: cfg.WorkerDeliveryMaxWorkers}
			} else {
				logger.Warn("BRONZE_ENCRYPTION_KEY is unset; this worker normalizes events but leaves planned deliveries queued")
			}

			softStopTimeout, hardBudget := computeWorkerShutdownBudgets(cfg.ShutdownTimeout)

			workers := queue.NewWorkersWithDelivery(logger, normalizer.NormalizeRawEvent, deliveryHandler)

			client, err := queue.NewWorkerClient(pool, workers, queue.Config{
				Schema:               cfg.RiverSchema,
				Logger:               logger,
				PollOnly:             cfg.RiverPollOnly,
				FetchCooldown:        cfg.WorkerFetchCooldown,
				JobTimeout:           cfg.WorkerJobTimeout,
				RescueStuckJobsAfter: cfg.WorkerRescueAfter,
				SoftStopTimeout:      softStopTimeout,
				Queues:               queues,
			})
			if err != nil {
				return fmt.Errorf("init river worker client: %w", err)
			}

			logger.Info("starting bronze worker",
				slog.String("version", buildinfo.Version),
				slog.String("river_schema", cfg.RiverSchema),
				slog.Bool("poll_only", cfg.RiverPollOnly),
				slog.Int("max_workers", cfg.WorkerMaxWorkers),
				slog.Int("delivery_max_workers", queues[queue.QueueDelivery].MaxWorkers),
				slog.Duration("fetch_cooldown", cfg.WorkerFetchCooldown),
				slog.Bool("delivery_enabled", deliveryHandler != nil),
				slog.String("delivery_breaker_store", cfg.DeliveryBreakerStore),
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
