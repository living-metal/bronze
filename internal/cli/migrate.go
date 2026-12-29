package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/db"
)

func newMigrateCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		migrationsDir    string
		allowDestructive bool
	)

	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Apply or roll back PostgreSQL goose and River schema migrations",
	}
	migrateCmd.PersistentFlags().StringVar(&migrationsDir, "dir", "", "Optional filesystem directory of SQL migrations (defaults to embedded migrations)")

	upCmd := &cobra.Command{
		Use:   "up",
		Short: "Apply all pending goose application and River queue migrations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cfg.MigratorDatabaseURL.IsEmpty() {
				return errors.New("BRONZE_MIGRATOR_DATABASE_URL is required to run migrations as bronze_migrator")
			}
			if cfg.DBSimpleProtocol {
				logger.Warn("BRONZE_DB_SIMPLE_PROTOCOL=true detected during migrate up; ensure BRONZE_MIGRATOR_DATABASE_URL uses a direct or session-pooled PostgreSQL connection (not PgBouncer transaction pooling)")
			}
			migrationsFS, sourceLabel, err := resolveMigrationsFS(migrationsDir, cmd.Flags().Changed("dir"))
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(ctx, db.PoolConfig{
				DatabaseURL:    cfg.MigratorDatabaseURL,
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       4,
				MinConns:       1,
			})
			if err != nil {
				return fmt.Errorf("connect migrator database: %w", err)
			}
			defer pool.Close()

			if roleErr := db.VerifyMigratorRole(ctx, pool); roleErr != nil {
				return fmt.Errorf("verify migrator role: %w", roleErr)
			}

			if err := db.MigrateUp(ctx, pool, db.MigrateOptions{
				MigrationsFS: migrationsFS,
				RiverSchema:  cfg.RiverSchema,
				Logger:       logger,
			}); err != nil {
				return err
			}

			logger.Info("database migrations applied",
				slog.String("migrations_source", sourceLabel),
				slog.String("river_schema", cfg.RiverSchema),
			)
			return nil
		},
	}

	downCmd := &cobra.Command{
		Use:   "down",
		Short: "Roll back the most recently applied goose application migration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfigAndLogger(rootOpts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if cfg.MigratorDatabaseURL.IsEmpty() {
				return errors.New("BRONZE_MIGRATOR_DATABASE_URL is required to roll back migrations as bronze_migrator")
			}
			if cfg.DBSimpleProtocol {
				logger.Warn("BRONZE_DB_SIMPLE_PROTOCOL=true detected during migrate down; ensure BRONZE_MIGRATOR_DATABASE_URL uses a direct or session-pooled PostgreSQL connection (not PgBouncer transaction pooling)")
			}
			migrationsFS, sourceLabel, err := resolveMigrationsFS(migrationsDir, cmd.Flags().Changed("dir"))
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			pool, err := db.NewPool(ctx, db.PoolConfig{
				DatabaseURL:    cfg.MigratorDatabaseURL,
				SimpleProtocol: cfg.DBSimpleProtocol,
				MaxConns:       4,
				MinConns:       1,
			})
			if err != nil {
				return fmt.Errorf("connect migrator database: %w", err)
			}
			defer pool.Close()

			if roleErr := db.VerifyMigratorRole(ctx, pool); roleErr != nil {
				return fmt.Errorf("verify migrator role: %w", roleErr)
			}

			if err := db.MigrateDownWithOptions(ctx, pool, migrationsFS, db.MigrateDownOptions{
				AllowDestructive: allowDestructive,
			}); err != nil {
				return err
			}

			logger.Info("rolled back latest goose migration", slog.String("migrations_source", sourceLabel))
			return nil
		},
	}
	downCmd.Flags().BoolVar(&allowDestructive, "allow-destructive", false, "Allow rolling back the initial schema migration (drops all application tables)")

	migrateCmd.AddCommand(upCmd, downCmd)
	return migrateCmd
}

func resolveMigrationsFS(dir string, dirExplicit bool) (fs.FS, string, error) {
	trimmed := strings.TrimSpace(dir)
	if dirExplicit && trimmed == "" {
		return nil, "", errors.New("--dir must not be empty")
	}
	if trimmed == "" {
		return migrations.FS, "embedded", nil
	}
	if err := validateMigrationsDir(trimmed); err != nil {
		return nil, "", err
	}
	dirFS := os.DirFS(trimmed)
	hasSQL, err := db.HasSQLMigrations(dirFS)
	if err != nil {
		return nil, "", err
	}
	if !hasSQL {
		return nil, "", fmt.Errorf("migrations directory %q: %w", trimmed, db.ErrNoSQLMigrations)
	}
	return dirFS, trimmed, nil
}

func validateMigrationsDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("migrations directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("migrations path %q is not a directory", dir)
	}
	return nil
}
