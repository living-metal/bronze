// Package cli implements the single-binary cobra command tree for bronze.
package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/logging"
)

type rootOptions struct {
	logLevel  string
	logFormat string
	lookupEnv func(string) (string, bool)
}

// NewRootCmd builds the top-level cobra command for the bronze binary.
func NewRootCmd() *cobra.Command {
	return newRootCmd(os.LookupEnv)
}

func newRootCmd(lookupEnv func(string) (string, bool)) *cobra.Command {
	opts := &rootOptions{lookupEnv: lookupEnv}

	cmd := &cobra.Command{
		Use:           "bronze",
		Short:         "Bronze — self-hosted financial webhook hub (Living Metal)",
		Long:          "Bronze (by Living Metal) is a single-binary financial webhook hub with transactional PostgreSQL 16+ intake, tenant RLS isolation and delivery history.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.PersistentFlags().StringVar(&opts.logLevel, "log-level", "", "Override log level (debug, info, warn, error)")
	cmd.PersistentFlags().StringVar(&opts.logFormat, "log-format", "", "Override log format (json, text)")

	cmd.AddCommand(
		newServeCmd(opts),
		newWorkerCmd(opts),
		newMigrateCmd(opts),
		newTenantsCmd(opts),
		newKeysCmd(opts),
		newSourcesCmd(opts),
		newOpenAPICmd(),
		newVersionCmd(),
	)

	return cmd
}

// groupCmd holds subcommands. It fails on an unknown one, where cobra alone would print help and exit 0.
func groupCmd(use, short string, subcommands ...*cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(subcommands...)
	return cmd
}

// withAPI adapts run to cobra. It builds the client, prints the heading and cancels on SIGINT, SIGTERM or SIGHUP.
func (o *rootOptions) withAPI(run func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		client, err := newAPIClient(o.lookupEnv, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		command := strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")
		if err := writeHeading(cmd.ErrOrStderr(), client.env, command); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer stop()
		return run(ctx, client, cmd, args)
	}
}

func loadConfigAndLogger(opts *rootOptions, out io.Writer) (config.Config, *slog.Logger, error) {
	cfg, err := config.Load(opts.lookupEnv)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("load config: %w", err)
	}

	if opts.logLevel != "" {
		cfg.LogLevel = opts.logLevel
	}
	if opts.logFormat != "" {
		cfg.LogFormat = opts.logFormat
	}
	if err = cfg.Validate(); err != nil {
		return config.Config{}, nil, fmt.Errorf("validate config: %w", err)
	}

	logger, err := logging.New(out, cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("initialize logger: %w", err)
	}

	return cfg, logger, nil
}
