package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/db"
)

func newTenantsCmd(opts *rootOptions) *cobra.Command {
	return groupCmd("tenants", "Create tenants and their first API keys on the server host", newTenantsCreateCmd(opts), newTenantsCreateKeyCmd(opts))
}

func newTenantsCreateCmd(opts *rootOptions) *cobra.Command {
	var slug, name string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a tenant",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return opts.asMigrator(cmd, "", func(ctx context.Context, migrator *pgxpool.Pool) error {
				tenant, err := access.CreateTenant(ctx, migrator, slug, name)
				if err != nil {
					return safeError{err}
				}
				return writeTable(cmd.OutOrStdout(), []string{"ID", "SLUG", "NAME", "STATUS"},
					[][]string{{tenant.ID.String(), tenant.Slug, tenant.Name, tenant.Status}})
			})
		},
	}
	cmd.Flags().StringVar(&slug, "slug", "", "Short unique name in lowercase letters, digits and hyphens (required)")
	cmd.Flags().StringVar(&name, "name", "", "Display name (required)")
	cobra.CheckErr(errors.Join(cmd.MarkFlagRequired("slug"), cmd.MarkFlagRequired("name")))
	return cmd
}

func newTenantsCreateKeyCmd(opts *rootOptions) *cobra.Command {
	var tenant, environment string
	cmd := &cobra.Command{
		Use:   "create-key",
		Short: "Create an API key with any scopes and save it to a new file",
		Args:  cobra.NoArgs,
	}
	cmd.Flags().StringVar(&tenant, "tenant", "", "Slug of the tenant (required)")
	cmd.Flags().StringVar(&environment, "environment", "", "sandbox or live (required)")
	cobra.CheckErr(errors.Join(cmd.MarkFlagRequired("tenant"), cmd.MarkFlagRequired("environment")))
	flags := addNewKeyFlags(cmd)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		env, err := db.ParseEnvironment(environment)
		if err != nil {
			return fmt.Errorf("--environment: %w", err)
		}
		return opts.asMigrator(cmd, env, func(ctx context.Context, migrator *pgxpool.Pool) error {
			return saveNewKey(flags.secretsOut, func() (access.CreateKeyResult, error) {
				created, err := access.CreateFirstKey(ctx, migrator, tenant, env, access.CreateKeyInput{Name: flags.name, Scopes: flags.scopes})
				if errors.Is(err, access.ErrOutcomeUnknown) {
					return created, fmt.Errorf("%w\nKey %s (%q) may exist, but its secret is lost. Create another key first. "+
						"Then use an admin key of this tenant and environment to run: bronze keys revoke %[2]s", safeError{err}, created.Key.ID, created.Key.Name)
				}
				if err != nil {
					return created, safeError{err}
				}
				return created, nil
			}, func(key access.KeyRecord) error {
				return writeKeys(cmd.OutOrStdout(), key)
			})
		})
	}
	return cmd
}

// asMigrator prints the heading and runs run with a bronze_migrator pool. SIGINT, SIGTERM or SIGHUP cancels it.
func (o *rootOptions) asMigrator(cmd *cobra.Command, env db.Environment, run func(ctx context.Context, migrator *pgxpool.Pool) error) error {
	if err := writeHeading(cmd.ErrOrStderr(), env, "tenants "+cmd.Name()); err != nil {
		return err
	}
	cfg, _, err := loadConfigAndLogger(o, cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	if cfg.MigratorDatabaseURL.IsEmpty() {
		return errors.New("BRONZE_MIGRATOR_DATABASE_URL is required to manage tenants as bronze_migrator")
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	pool, err := db.NewPool(ctx, db.PoolConfig{
		DatabaseURL:    cfg.MigratorDatabaseURL,
		SimpleProtocol: cfg.DBSimpleProtocol,
		MaxConns:       1,
	})
	if err != nil {
		return fmt.Errorf("connect migrator database: %w", safeError{err})
	}
	defer pool.Close()
	if err := db.VerifyMigratorRole(ctx, pool); err != nil {
		return fmt.Errorf("verify migrator role: %w", safeError{err})
	}
	return run(ctx, pool)
}
