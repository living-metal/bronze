package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/buildinfo"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/probe"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/routing"
)

const readinessPingTimeout = 3 * time.Second

func newServeCmd(rootOpts *rootOptions) *cobra.Command {
	var addr string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the bronze HTTP ingestion and API server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("addr") {
				cfg.HTTPAddr = addr
				if err = cfg.Validate(); err != nil {
					return fmt.Errorf("validate config: %w", err)
				}
			}
			slog.SetDefault(logger)

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var (
				pool          *pgxpool.Pool
				readiness     api.ReadinessChecker
				ingester      api.Ingester
				authenticator api.KeyAuthenticator
				ledgerStore   ledger.QueryStore
				routeSvc      routing.Service
				deliveryStore delivery.QueryStore
				replaySvc     delivery.ReplayService
			)

			if !cfg.DatabaseURL.IsEmpty() {
				pool, err = db.NewPool(ctx, db.PoolConfig{
					DatabaseURL:    cfg.DatabaseURL,
					SimpleProtocol: cfg.DBSimpleProtocol,
					MaxConns:       cfg.DBMaxConns,
					MinConns:       cfg.DBMinConns,
				})
				if err != nil {
					return fmt.Errorf("connect database: %w", err)
				}
				defer pool.Close()

				if roleErr := db.VerifyAppRole(ctx, pool); roleErr != nil {
					return fmt.Errorf("verify database role: %w", roleErr)
				}

				authenticator, err = api.NewPostgresKeyAuthenticator(pool)
				if err != nil {
					return fmt.Errorf("init api key authenticator: %w", err)
				}

				ledgerStore, err = ledger.NewPostgresQueryStore(pool)
				if err != nil {
					return fmt.Errorf("init ledger query store: %w", err)
				}

				riverClient, riverErr := queue.NewInsertOnlyClient(pool, queue.Config{
					Schema: cfg.RiverSchema,
					Logger: logger,
				})
				if riverErr != nil {
					return fmt.Errorf("init river client: %w", riverErr)
				}

				deliveryStore, err = delivery.NewPostgresQueryStore(pool)
				if err != nil {
					return fmt.Errorf("init delivery query store: %w", err)
				}

				replaySvc, err = delivery.NewPostgresReplayService(pool, riverClient)
				if err != nil {
					return fmt.Errorf("init replay service: %w", err)
				}

				if !cfg.EncryptionKey.IsEmpty() {
					keyring, krErr := crypto.NewKeyringFromConfig(
						cfg.EncryptionKeyVersion,
						cfg.EncryptionKey.Value(),
						cfg.PreviousEncryptionKeys.Value(),
					)
					if krErr != nil {
						return fmt.Errorf("init encryption keyring: %w", krErr)
					}

					registry, regErr := ingest.NewBuiltinRegistry()
					if regErr != nil {
						return fmt.Errorf("init adapter registry: %w", regErr)
					}

					ingesterSvc, svcErr := ingest.NewPostgresService(pool, riverClient, keyring, ingest.SourceCacheOptions{
						TTL:             cfg.SourceCacheTTL,
						RefreshCooldown: cfg.SourceRefreshCooldown,
						Registry:        registry,
					})
					if svcErr != nil {
						return fmt.Errorf("init ingestion service: %w", svcErr)
					}
					stopPruner := ingesterSvc.StartCachePruner(ctx, 0)
					defer stopPruner()
					ingester = ingesterSvc

					routeSvc, err = routing.NewPostgresService(pool, riverClient, keyring)
					if err != nil {
						return fmt.Errorf("init route service: %w", err)
					}
				} else {
					logger.Warn("BRONZE_ENCRYPTION_KEY is unset; POST /v1/ingest/{source_id}, /v1/routes and /readyz will return 503 until configured")
				}

				checks := []probe.NamedCheck{
					{
						Name: "ingestion",
						Check: func(_ context.Context) error {
							if ingester == nil {
								return errors.New("BRONZE_ENCRYPTION_KEY is not configured")
							}
							return nil
						},
					},
					{
						Name: "postgres",
						Check: func(checkCtx context.Context) error {
							return db.VerifyRuntimeReadiness(checkCtx, pool, cfg.RiverSchema)
						},
					},
				}

				readiness = probe.NewCompositeChecker(readinessPingTimeout, checks...)
			}

			apiServer := api.New(api.Options{
				Logger:              logger,
				Readiness:           readiness,
				Ingester:            ingester,
				Authenticator:       authenticator,
				Ledger:              ledgerStore,
				Routes:              routeSvc,
				Deliveries:          deliveryStore,
				Replay:              replaySvc,
				MaxIngestBodyBytes:  cfg.MaxIngestBodyBytes,
				MaxConcurrentIngest: cfg.MaxConcurrentIngest,
				IngestTimeout:       cfg.IngestTimeout,
			})
			httpServer := api.NewHTTPServer(cfg.HTTPAddr, apiServer.Router, cfg, logger)

			errCh := make(chan error, 1)
			go func() {
				logger.Info("starting bronze HTTP server",
					slog.String("addr", cfg.HTTPAddr),
					slog.String("version", buildinfo.Version),
					slog.Bool("db_configured", pool != nil),
					slog.Bool("ingest_enabled", ingester != nil),
				)
				if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					errCh <- serveErr
					return
				}
				errCh <- nil
			}()

			select {
			case serveErr := <-errCh:
				return serveErr
			case <-ctx.Done():
				stop()
				logger.Info("shutting down bronze HTTP server")
				shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
				defer cancel()

				if shutdownErr := httpServer.Shutdown(shutdownCtx); shutdownErr != nil {
					if closeErr := httpServer.Close(); closeErr != nil {
						logger.Warn("force-close http server failed", slog.String("error", closeErr.Error()))
					}
					if serveErr := <-errCh; serveErr != nil {
						logger.Warn("http server returned error after force close", slog.String("error", serveErr.Error()))
					}
					return fmt.Errorf("shutdown http server: %w", shutdownErr)
				}
				return <-errCh
			}
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "", "HTTP listen address (overrides BRONZE_HTTP_ADDR)")
	return cmd
}
