package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/sources"
)

const sourcesPath = "/v1/sources"

func newSourcesCmd(opts *rootOptions) *cobra.Command {
	return groupCmd("sources", "Connect payment providers and rotate their signing secrets",
		newSourcesCreateCmd(opts),
		newSourcesListCmd(opts),
		newSourcesGetCmd(opts),
		newSourcesUpdateCmd(opts),
		newSourcesStatusCmd(opts, "pause", "paused", "Answer webhooks with 503, so that the provider sends them again later"),
		newSourcesStatusCmd(opts, "resume", "active", "Accept webhooks again"),
		newSourcesStatusCmd(opts, "disable", "disabled", "Answer webhooks with 404"),
		newSourcesRotateSecretCmd(opts),
		newSourcesFinishRotationCmd(opts),
	)
}

func newSourcesCreateCmd(opts *rootOptions) *cobra.Command {
	var name, provider string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a source and print the webhook URL to register with the provider",
		Args:  cobra.ExactArgs(0), // unlike NoArgs, its error does not repeat the argument, which may be the secret
	}
	cmd.Flags().StringVar(&name, "name", "", "Name of the source, unique per tenant and environment (required)")
	cmd.Flags().StringVar(&provider, "provider", "", "stripe or custom_hmac. It cannot be changed later (required)")
	cobra.CheckErr(errors.Join(cmd.MarkFlagRequired("name"), cmd.MarkFlagRequired("provider")))
	flags := addSourceFlags(cmd)
	secretStdin := addSecretStdinFlag(cmd)
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, _ []string) error {
		config, replayWindow, err := flags.parse(cmd)
		if err != nil {
			return err
		}
		var request api.CreateSourceInput
		request.Body.Name, request.Body.Provider = name, provider
		request.Body.Config, request.Body.ReplayWindowSeconds = config, replayWindow
		if request.Body.SigningSecret, err = opts.sourceSecret(ctx, cmd.InOrStdin(), *secretStdin); err != nil {
			return err
		}

		var source sources.SourceRecord
		answer, err := c.do(ctx, http.MethodPost, sourcesPath, nil, request.Body, &source)
		if err == nil && source.ID == uuid.Nil {
			err = fmt.Errorf("%w: the server's answer holds no source", errOutcomeUnknown)
		}
		if errors.Is(err, errOutcomeUnknown) {
			return fmt.Errorf("%w\nSource %q may or may not exist. Look for it with: bronze sources list", err, name)
		}
		if err != nil {
			return err
		}
		return writeSources(cmd, c, *asJSON, answer, source)
	})
	return cmd
}

func newSourcesListCmd(opts *rootOptions) *cobra.Command {
	var status string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List sources, newest first",
		Args:  cobra.NoArgs,
	}
	cmd.Flags().StringVar(&status, "status", "", "Only sources that are active, paused or disabled")
	page := addPageFlags(cmd)
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, _ []string) error {
		query := page.query()
		if status != "" {
			query.Set("status", status)
		}
		var list sources.SourcePage
		answer, err := c.do(ctx, http.MethodGet, sourcesPath, query, nil, &list)
		if err != nil {
			return err
		}
		err = writeSources(cmd, c, *asJSON, answer, list.Data...)
		if err != nil {
			return err
		}
		return writeNextPage(cmd.ErrOrStderr(), "sources", list.NextCursor)
	})
	return cmd
}

func newSourcesGetCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "get <source>",
		Short: "Show a source by its ID or exact name. Its config is only in --json",
		Args:  cobra.ExactArgs(1),
	}
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		id, err := resolveID(ctx, c, sourcesPath, "source", args[0])
		if err != nil {
			return err
		}
		var source sources.SourceRecord
		answer, err := c.do(ctx, http.MethodGet, sourcesPath+"/"+id.String(), nil, nil, &source)
		if err == nil && source.ID != id {
			err = errors.New("the server's answer does not show the source")
		}
		if err != nil {
			return err
		}
		return writeSources(cmd, c, *asJSON, answer, source)
	})
	return cmd
}

func newSourcesUpdateCmd(opts *rootOptions) *cobra.Command {
	var name string
	cmd := &cobra.Command{
		Use:   "update <source>",
		Short: "Change the name, config or replay window of a source",
		Args:  cobra.ExactArgs(1),
	}
	cmd.Flags().StringVar(&name, "name", "", "New name of the source")
	flags := addSourceFlags(cmd)
	cmd.MarkFlagsOneRequired("name", "config", "replay-window")
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		config, replayWindow, err := flags.parse(cmd)
		if err != nil {
			return err
		}
		var body api.UpdateSourceBody
		if cmd.Flags().Changed("name") {
			body.Name = &name
		}
		if config != nil {
			body.Config = &config
		}
		if replayWindow != 0 {
			body.ReplayWindowSeconds = &replayWindow
		}
		source, answer, err := changeSource(ctx, c, args[0], http.MethodPatch, "", body)
		if err != nil {
			return err
		}
		return writeSources(cmd, c, *asJSON, answer, source)
	})
	return cmd
}

func newSourcesStatusCmd(opts *rootOptions, verb, status, short string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   verb + " <source>",
		Short: short,
		Args:  cobra.ExactArgs(1),
	}
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		var request api.SetSourceStatusInput
		request.Body.Status = status
		source, answer, err := changeSource(ctx, c, args[0], http.MethodPost, "/status", request.Body)
		if err != nil {
			return err
		}
		return writeSources(cmd, c, *asJSON, answer, source)
	})
	return cmd
}

func newSourcesRotateSecretCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rotate-secret <source>",
		Short: "Set a new signing secret and accept the previous one until finish-rotation",
		Args:  cobra.ExactArgs(1),
	}
	secretStdin := addSecretStdinFlag(cmd)
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		var request api.RotateSourceSecretInput
		var err error
		if request.Body.SigningSecret, err = opts.sourceSecret(ctx, cmd.InOrStdin(), *secretStdin); err != nil {
			return err
		}
		if args[0] == request.Body.SigningSecret { // looking for a source of that name would send and print the secret
			return errors.New("<source> must be the source's ID or exact name, not the signing secret")
		}
		source, answer, err := changeSource(ctx, c, args[0], http.MethodPost, "/rotate-secret", request.Body)
		if err != nil {
			return err
		}
		return writeSources(cmd, c, *asJSON, answer, source)
	})
	return cmd
}

func newSourcesFinishRotationCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "finish-rotation <source>",
		Short: "Stop accepting the previous signing secret, once the provider signs with the new one",
		Args:  cobra.ExactArgs(1),
	}
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		source, answer, err := changeSource(ctx, c, args[0], http.MethodDelete, "/secondary-secret", nil)
		if err == nil && source.HasSecondarySecret {
			err = errors.New("the server's answer shows that the previous secret is still accepted")
		}
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(cmd.OutOrStdout(), answer)
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "Only the current secret is accepted.")
		return err
	})
	return cmd
}

// sourceFlags are the settings that both create and update take.
type sourceFlags struct {
	configFile   string
	replayWindow time.Duration
}

func addSourceFlags(cmd *cobra.Command) *sourceFlags {
	flags := &sourceFlags{}
	cmd.Flags().StringVar(&flags.configFile, "config", "", "File that holds the whole provider config as one JSON object")
	cmd.Flags().DurationVar(&flags.replayWindow, "replay-window", 0, "Maximum age of a signed webhook, from 1s to 24h. A new source starts with 5m")
	return flags
}

// parse returns the config as written in its file, and the replay window in seconds. A flag that was not given leaves its zero value.
func (f *sourceFlags) parse(cmd *cobra.Command) (config ledger.JSONObject, replayWindow int32, err error) {
	if cmd.Flags().Changed("config") {
		if config, err = os.ReadFile(f.configFile); err != nil {
			return nil, 0, fmt.Errorf("--config: %w", err)
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(config, &object) != nil || object == nil { // the parser's message could quote the file
			return nil, 0, fmt.Errorf("--config: %q must hold one JSON object", f.configFile)
		}
	}
	if cmd.Flags().Changed("replay-window") {
		if f.replayWindow < time.Second || f.replayWindow > 24*time.Hour || f.replayWindow%time.Second != 0 {
			return nil, 0, errors.New("--replay-window must be a time in whole seconds from 1s to 24h, such as 5m")
		}
		replayWindow = int32(f.replayWindow / time.Second)
	}
	return config, replayWindow, nil
}

// addSecretStdinFlag adds --secret-stdin. Its parse error would repeat the value, which may be the secret.
func addSecretStdinFlag(cmd *cobra.Command) *bool {
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		if strings.Contains(err.Error(), `for "--secret-stdin" flag`) {
			return errors.New("--secret-stdin takes no value. It reads the secret from stdin")
		}
		return err
	})
	return cmd.Flags().Bool("secret-stdin", false, "Read the provider's signing secret from stdin instead of BRONZE_SOURCE_SECRET")
}

// sourceSecret runs readSourceSecret until ctx ends, because a blocked read of stdin does not notice Ctrl-C.
func (o *rootOptions) sourceSecret(ctx context.Context, stdin io.Reader, fromStdin bool) (string, error) {
	var secret string
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		secret, err = readSourceSecret(o.lookupEnv, stdin, fromStdin)
	}()
	select {
	case <-done:
		return secret, err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// readSourceSecret returns the provider's signing secret from BRONZE_SOURCE_SECRET, or from stdin without its line ending.
// Its errors never quote the secret.
func readSourceSecret(lookupEnv func(string) (string, bool), stdin io.Reader, fromStdin bool) (string, error) {
	secret, _ := lookupEnv("BRONZE_SOURCE_SECRET")
	if fromStdin == (secret != "") {
		return "", errors.New("give the signing secret either in BRONZE_SOURCE_SECRET or on stdin with --secret-stdin, not both")
	}
	if !fromStdin {
		return secret, nil
	}
	input, err := io.ReadAll(io.LimitReader(stdin, sources.MaxSecretBytes+3)) // room for the line ending and one byte too many
	if err != nil {
		return "", fmt.Errorf("read the signing secret from stdin: %w", err)
	}
	secret = string(input)
	if line, ok := strings.CutSuffix(secret, "\n"); ok {
		secret = strings.TrimSuffix(line, "\r")
	}
	if secret == "" || len(secret) > sources.MaxSecretBytes || strings.Contains(secret, "\n") {
		return "", fmt.Errorf("stdin must hold the signing secret as one line of 1 to %d bytes", sources.MaxSecretBytes)
	}
	return secret, nil
}

// resolveID returns ref when it is a UUID, otherwise the ID of the one item at listPath with exactly that name.
func resolveID(ctx context.Context, c *apiClient, listPath, kind, ref string) (uuid.UUID, error) {
	if ref == "" { // the server reads an empty name as "any"
		return uuid.Nil, fmt.Errorf("the %s is empty. Give its ID or exact name", kind)
	}
	if id, ok := parseID(ref); ok {
		return id, nil
	}
	var page struct {
		Data []struct {
			ID   uuid.UUID
			Name string
		}
	}
	if _, err := c.do(ctx, http.MethodGet, listPath, url.Values{"name": {ref}}, nil, &page); err != nil {
		return uuid.Nil, fmt.Errorf("look for the %s named %q: %w", kind, ref, err)
	}
	var ids []uuid.UUID
	for _, item := range page.Data {
		if item.Name == ref {
			ids = append(ids, item.ID)
		}
	}
	switch len(ids) {
	case 0:
		return uuid.Nil, fmt.Errorf("no %s named %q", kind, ref)
	case 1:
		return ids[0], nil
	default:
		return uuid.Nil, fmt.Errorf("more than one %s is named %q. Use one of these IDs instead: %v", kind, ref, ids)
	}
}

// changeSource sends one change of the source that ref names and returns the source as it is afterwards.
func changeSource(ctx context.Context, c *apiClient, ref, method, action string, body any) (source sources.SourceRecord, answer json.RawMessage, err error) {
	id, err := resolveID(ctx, c, sourcesPath, "source", ref)
	if err != nil {
		return source, nil, err
	}
	answer, err = c.do(ctx, method, sourcesPath+"/"+id.String()+action, nil, body, &source)
	if err == nil && source.ID != id {
		err = fmt.Errorf("%w: the server's answer does not show the source", errOutcomeUnknown)
	}
	if errors.Is(err, errOutcomeUnknown) {
		err = fmt.Errorf("%w\nSource %q may or may not have changed. Check it with: bronze sources get %s", err, ref, id)
	}
	return source, answer, err
}

// writeSources writes the answer as JSON, or a table with one row per source in list.
func writeSources(cmd *cobra.Command, c *apiClient, asJSON bool, answer json.RawMessage, list ...sources.SourceRecord) error {
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), answer)
	}
	rows := make([][]string, len(list))
	for i := range list {
		source := &list[i]
		previous := "none"
		if source.HasSecondarySecret {
			previous = "accepted"
			if source.SecretRotatedAt != nil {
				previous += " since " + source.SecretRotatedAt.UTC().Format(time.RFC3339)
			}
		}
		rows[i] = []string{
			source.ID.String(), source.Name, source.Provider, source.Status,
			(time.Duration(source.ReplayWindowSeconds) * time.Second).String(), previous, c.publicURL(source.IngestPath),
		}
	}
	return writeTable(cmd.OutOrStdout(), []string{"ID", "NAME", "PROVIDER", "STATUS", "REPLAY WINDOW", "PREVIOUS SECRET", "WEBHOOK URL"}, rows)
}
