package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/api"
)

func newKeysCmd(opts *rootOptions) *cobra.Command {
	return groupCmd("keys", "Create, list and revoke API keys", newKeysCreateCmd(opts), newKeysListCmd(opts), newKeysRevokeCmd(opts))
}

func newKeysCreateCmd(opts *rootOptions) *cobra.Command {
	var expiresIn string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create an API key and save it to a new file",
		Args:  cobra.NoArgs,
	}
	flags := addNewKeyFlags(cmd)
	cmd.Flags().StringVar(&expiresIn, "expires-in", "", "Time until the key expires, such as 90d, 36h or 1h30m (default never)")
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, _ []string) error {
		var request api.CreateAPIKeyInput
		request.Body.Name, request.Body.Scopes = flags.name, flags.scopes
		if cmd.Flags().Changed("expires-in") { // an empty value must not mean "never"
			expiry, err := parseExpiry(expiresIn)
			if err != nil {
				return fmt.Errorf("--expires-in: %w", err)
			}
			request.Body.ExpiresInSeconds = int64(expiry / time.Second)
		}

		var answer json.RawMessage
		return saveNewKey(flags.secretsOut, func() (created access.CreateKeyResult, err error) {
			answer, err = c.do(ctx, http.MethodPost, "/v1/api-keys", nil, request.Body, &created)
			if err == nil && created.APIKey == "" {
				err = fmt.Errorf("%w: the server's answer holds no key", errOutcomeUnknown)
			}
			if errors.Is(err, errOutcomeUnknown) {
				err = fmt.Errorf("%w\nA key named %q may exist, but its secret is lost. Look for it with: bronze keys list\n"+
					"The newest key comes first, and --json shows created_at. If it is there, run: bronze keys revoke <id>", err, flags.name)
			}
			return created, err
		}, func(key access.KeyRecord) error {
			if *asJSON {
				return writeJSON(cmd.OutOrStdout(), answer, "api_key")
			}
			return writeKeys(cmd.OutOrStdout(), key)
		})
	})
	return cmd
}

func newKeysListCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List API keys, newest first, including revoked and expired ones",
		Args:  cobra.NoArgs,
	}
	page := addPageFlags(cmd)
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, _ []string) error {
		var keys access.KeyPage
		answer, err := c.do(ctx, http.MethodGet, "/v1/api-keys", page.query(), nil, &keys)
		if err != nil {
			return err
		}
		if *asJSON {
			err = writeJSON(cmd.OutOrStdout(), answer)
		} else {
			err = writeKeys(cmd.OutOrStdout(), keys.Data...)
		}
		if err != nil {
			return err
		}
		return writeNextPage(cmd.ErrOrStderr(), "keys", keys.NextCursor)
	})
	return cmd
}

func newKeysRevokeCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke an API key for good",
		Args:  cobra.ExactArgs(1),
	}
	asJSON := addJSONFlag(cmd)
	cmd.RunE = opts.withAPI(func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		id, ok := parseID(args[0])
		if !ok { // the argument may be the key itself, so it is not shown
			return errors.New("<id> must be the ID that bronze keys list shows, not the key itself")
		}
		var key access.KeyRecord
		answer, err := c.do(ctx, http.MethodPost, "/v1/api-keys/"+id.String()+"/revoke", nil, nil, &key)
		if err == nil && key.RevokedAt == nil {
			err = fmt.Errorf("%w: the server's answer does not show a revoked key", errOutcomeUnknown)
		}
		if errors.Is(err, errOutcomeUnknown) {
			return fmt.Errorf("%w\nKey %s may or may not be revoked. Run the command again: revoking a key twice changes nothing", err, id)
		}
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(cmd.OutOrStdout(), answer)
		}
		return writeKeys(cmd.OutOrStdout(), key)
	})
	return cmd
}

// newKeyFlags are the flags of every command that creates a key.
type newKeyFlags struct {
	name       string
	scopes     []string
	secretsOut string
}

func addNewKeyFlags(cmd *cobra.Command) *newKeyFlags {
	flags := &newKeyFlags{}
	cmd.Flags().StringVar(&flags.name, "name", "", "Name of the key. Use one key per person or system (required)")
	cmd.Flags().StringSliceVar(&flags.scopes, "scopes", nil, "Comma-separated scopes: admin, read, ingest, replay or payload. admin includes read, ingest and replay, but not payload (required)")
	cmd.Flags().StringVar(&flags.secretsOut, "secrets-out", "", "New file that receives the key, which is never printed (required)")
	cobra.CheckErr(errors.Join(cmd.MarkFlagRequired("name"), cmd.MarkFlagRequired("scopes")))
	return flags
}

// saveNewKey opens the secrets file, runs create, saves the key it returns and prints its record. A failed create leaves no file.
func saveNewKey(path string, create func() (access.CreateKeyResult, error), printKey func(access.KeyRecord) error) error {
	if path == "" {
		return errors.New("--secrets-out is required, because the key is given out only once")
	}
	file, err := createSecretsFile(path)
	if err != nil {
		return err
	}
	created, err := create()
	if err != nil {
		return errors.Join(err, file.close())
	}
	key := created.Key
	err = file.append(secretLine{Type: "api_key", ID: key.ID.String(), Name: key.Name, Secret: created.APIKey})
	if err = errors.Join(err, file.close()); err != nil {
		return fmt.Errorf("key %s (%q) was created, but it could not be saved: %w\nRevoke it with: bronze keys revoke %[1]s", key.ID, key.Name, err)
	}
	signal.Ignore(syscall.SIGPIPE) // a closed pipe would otherwise end the process before it can say that the key exists
	if err = printKey(key); err != nil {
		return fmt.Errorf("key %s (%q) was created and saved, but the result could not be printed: %w", key.ID, key.Name, err)
	}
	return nil
}

// writeKeys writes one table row per key.
func writeKeys(w io.Writer, keys ...access.KeyRecord) error {
	rows := make([][]string, len(keys))
	for i := range keys {
		key := &keys[i]
		createdBy, expires, status := "-", "never", "active"
		if key.CreatedByKeyID != nil {
			createdBy = key.CreatedByKeyID.String()
		}
		if key.ExpiresAt != nil {
			expires = key.ExpiresAt.UTC().Format(time.RFC3339)
			if !key.ExpiresAt.After(time.Now()) {
				status = "expired"
			}
		}
		if key.RevokedAt != nil {
			status = "revoked"
		}
		rows[i] = []string{key.ID.String(), key.Name, key.KeyPrefix, strings.Join(key.Scopes, ","), createdBy, expires, status}
	}
	return writeTable(w, []string{"ID", "NAME", "PREFIX", "SCOPES", "CREATED BY", "EXPIRES", "STATUS"}, rows)
}

// parseExpiry reads a duration such as 90d, 36h or 1h30m. The server decides which lengths it accepts.
func parseExpiry(s string) (time.Duration, error) {
	var expiry time.Duration
	var err error
	if number, ok := strings.CutSuffix(s, "d"); ok {
		var days int64
		days, err = strconv.ParseInt(number, 10, 16) // 16 bits cannot overflow a Duration
		expiry = time.Duration(days) * 24 * time.Hour
	} else {
		expiry, err = time.ParseDuration(s)
	}
	if err != nil || expiry <= 0 || expiry%time.Second != 0 {
		return 0, fmt.Errorf("%q is not valid or is too long. Use a time in whole seconds, such as 90d, 36h or 1h30m", s)
	}
	return expiry, nil
}

// parseID reads a UUID in its usual form. uuid.Parse alone also takes any 38 characters with a UUID in the middle.
func parseID(s string) (id uuid.UUID, ok bool) {
	id, err := uuid.Parse(s)
	return id, err == nil && strings.EqualFold(id.String(), s)
}

func addJSONFlag(cmd *cobra.Command) *bool {
	return cmd.Flags().Bool("json", false, "Print the API's answer as JSON, without one-time secrets")
}

// pageFlags select one page of a list.
type pageFlags struct {
	limit  int
	cursor string
}

func addPageFlags(cmd *cobra.Command) *pageFlags {
	flags := &pageFlags{}
	cmd.Flags().IntVar(&flags.limit, "limit", 100, "Maximum number of results")
	cmd.Flags().StringVar(&flags.cursor, "cursor", "", "Cursor that the previous page printed")
	return flags
}

// writeNextPage says how to get the page after this one. The last page has no nextCursor.
func writeNextPage(w io.Writer, items, nextCursor string) error {
	if nextCursor == "" {
		return nil
	}
	_, err := fmt.Fprintf(w, "There are more %s. For the next page, add: --cursor %s\n", items, safeText(nextCursor))
	return err
}

func (f *pageFlags) query() url.Values {
	query := url.Values{"limit": {strconv.Itoa(f.limit)}}
	if f.cursor != "" {
		query.Set("cursor", f.cursor)
	}
	return query
}
