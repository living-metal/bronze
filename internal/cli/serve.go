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

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/buildinfo"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/delivery"
	"github.com/living-metal/bronze/internal/ingest"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/probe"
	"github.com/living-metal/bronze/internal/queue"
	"github.com/living-metal/bronze/internal/ratelimit"
	"github.com/living-metal/bronze/internal/routing"
	"github.com/living-metal/bronze/internal/sources"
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

			var pool *pgxpool.Pool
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
			}

			opts, stopPruner, err := wireAPI(ctx, cfg, logger, pool)
			if err != nil {
				return err
			}
			defer stopPruner()

			apiServer := api.New(opts)
			httpServer := api.NewHTTPServer(cfg.HTTPAddr, apiServer.Router, cfg, logger)

			errCh := make(chan error, 1)
			go func() {
				logger.Info("starting bronze HTTP server",
					slog.String("addr", cfg.HTTPAddr),
					slog.String("version", buildinfo.Version),
					slog.Bool("db_configured", pool != nil),
					slog.Bool("ingest_enabled", opts.Ingester != nil),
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

// wireAPI builds every API dependency from cfg. stop ends the source cache pruner.
// A service whose settings are missing stays a nil interface, which the API answers with 503. A nil pool leaves them all unset.
func wireAPI(ctx context.Context, cfg config.Config, logger *slog.Logger, pool *pgxpool.Pool) (opts api.Options, stop func(), err error) {
	stop = func() {}
	opts = api.Options{
		Logger:              logger,
		TenantLimiter:       ratelimit.NewTenantLimiter(cfg.TenantAPIRateLimit),
		MaxIngestBodyBytes:  cfg.MaxIngestBodyBytes,
		MaxConcurrentIngest: cfg.MaxConcurrentIngest,
		IngestTimeout:       cfg.IngestTimeout,
	}
	if pool == nil {
		return opts, stop, nil
	}

	if opts.Authenticator, err = api.NewPostgresKeyAuthenticator(pool); err != nil {
		return opts, stop, fmt.Errorf("init api key authenticator: %w", err)
	}
	if opts.Keys, err = access.NewPostgresKeyService(pool); err != nil {
		return opts, stop, fmt.Errorf("init api key service: %w", err)
	}
	if opts.Ledger, err = ledger.NewPostgresQueryStore(pool); err != nil {
		return opts, stop, fmt.Errorf("init ledger query store: %w", err)
	}
	riverClient, err := queue.NewInsertOnlyClient(pool, queue.Config{Schema: cfg.RiverSchema, Logger: logger})
	if err != nil {
		return opts, stop, fmt.Errorf("init river client: %w", err)
	}
	if opts.Deliveries, err = delivery.NewPostgresQueryStore(pool); err != nil {
		return opts, stop, fmt.Errorf("init delivery query store: %w", err)
	}
	if opts.Replay, err = delivery.NewPostgresReplayService(pool, riverClient); err != nil {
		return opts, stop, fmt.Errorf("init replay service: %w", err)
	}

	if cfg.EncryptionKey.IsEmpty() {
		logger.Warn("BRONZE_ENCRYPTION_KEY is unset; POST /v1/ingest/{source_id}, /v1/routes, /v1/sources and /readyz will return 503 until configured")
	} else {
		keyring, err := crypto.NewKeyringFromConfig(cfg.EncryptionKeyVersion, cfg.EncryptionKey.Value(), cfg.PreviousEncryptionKeys.Value())
		if err != nil {
			return opts, stop, fmt.Errorf("init encryption keyring: %w", err)
		}
		registry, err := ingest.NewBuiltinRegistry()
		if err != nil {
			return opts, stop, fmt.Errorf("init adapter registry: %w", err)
		}
		ingester, err := ingest.NewPostgresService(pool, riverClient, keyring, ingest.SourceCacheOptions{
			TTL:             cfg.SourceCacheTTL,
			RefreshCooldown: cfg.SourceRefreshCooldown,
			Registry:        registry,
		})
		if err != nil {
			return opts, stop, fmt.Errorf("init ingestion service: %w", err)
		}
		ingester.SetTenantLimiter(ratelimit.NewTenantLimiter(cfg.TenantIngestRateLimit))
		if opts.Routes, err = routing.NewPostgresService(pool, riverClient, keyring); err != nil {
			return opts, stop, fmt.Errorf("init route service: %w", err)
		}
		if opts.Sources, err = sources.NewPostgresService(pool, keyring, registry, cfg.RiverSchema); err != nil {
			return opts, stop, fmt.Errorf("init source service: %w", err)
		}
		opts.Ingester = ingester
		stop = ingester.StartCachePruner(ctx, 0) // last, so that no error leaves it running
	}

	opts.Readiness = probe.NewCompositeChecker(readinessPingTimeout,
		probe.NamedCheck{
			Name: "ingestion",
			Check: func(context.Context) error {
				if opts.Ingester == nil {
					return errors.New("BRONZE_ENCRYPTION_KEY is not configured")
				}
				return nil
			},
		},
		probe.NamedCheck{
			Name: "postgres",
			Check: func(checkCtx context.Context) error {
				return db.VerifyRuntimeReadiness(checkCtx, pool, cfg.RiverSchema)
			},
		},
	)
	return opts, stop, nil
}
