package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestRootVersionAndOpenAPICommands(t *testing.T) {
	t.Parallel()

	var versionOut bytes.Buffer
	cmd := NewRootCmd()
	cmd.SetOut(&versionOut)
	cmd.SetArgs([]string{"version"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("bronze version error = %v", err)
	}
	if !strings.HasPrefix(versionOut.String(), "bronze ") {
		t.Fatalf("version output = %q, want prefix %q", versionOut.String(), "bronze ")
	}

	var specOut bytes.Buffer
	oaCmd := NewRootCmd()
	oaCmd.SetOut(&specOut)
	oaCmd.SetArgs([]string{"openapi"})
	if err := oaCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("bronze openapi error = %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(specOut.Bytes(), &parsed); err != nil {
		t.Fatalf("openapi output invalid JSON: %v", err)
	}

	outFile := filepath.Join(t.TempDir(), "openapi.json")
	oaFileCmd := NewRootCmd()
	oaFileCmd.SetArgs([]string{"openapi", "--out", outFile})
	if err := oaFileCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("bronze openapi --out error = %v", err)
	}
}

func TestWorkerShutdownBudgets(t *testing.T) {
	t.Parallel()

	soft, hard := computeWorkerShutdownBudgets(15 * time.Second)
	if soft != 10*time.Second || hard != 5*time.Second {
		t.Fatalf("budgets(15s) = (%v, %v), want (10s, 5s)", soft, hard)
	}

	softShort, hardShort := computeWorkerShutdownBudgets(2 * time.Second)
	if softShort <= 0 || hardShort <= 0 || softShort+hardShort > 2*time.Second {
		t.Fatalf("budgets(2s) = (%v, %v), want positive values summing <= 2s", softShort, hardShort)
	}
}

func TestComputeDeliverySlotCaps(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		workers   int
		wantRoute int
		wantTen   int
	}{
		{workers: 1, wantRoute: 1, wantTen: 1},
		{workers: 2, wantRoute: 1, wantTen: 1},
		{workers: 4, wantRoute: 2, wantTen: 3},
		{workers: 20, wantRoute: 10, wantTen: 15},
	} {
		gotRoute, gotTen := computeDeliverySlotCaps(tc.workers)
		if gotRoute != tc.wantRoute || gotTen != tc.wantTen {
			t.Errorf("computeDeliverySlotCaps(%d) = (%d, %d), want (%d, %d)",
				tc.workers, gotRoute, gotTen, tc.wantRoute, tc.wantTen)
		}
	}

	route20, ten20 := computeDeliverySlotCaps(20)
	if route20 >= ten20 || ten20 >= 20 {
		t.Fatalf("at 20 workers, caps (%d, %d) must satisfy route < tenant < total", route20, ten20)
	}
}

func TestCLIRejectsUnexpectedArgsAndEmptyMigrationsDir(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"version", "extra"},
		{"openapi", "extra"},
		{"serve", "extra"},
		{"worker", "extra"},
		{"migrate", "up", "extra"},
		{"migrate", "down", "extra"},
		{"migrate", "typo"},
	} {
		cmd := NewRootCmd()
		cmd.SetArgs(args)
		if err := cmd.ExecuteContext(t.Context()); err == nil {
			t.Fatalf("bronze %v succeeded, want cobra.NoArgs error", args)
		}
	}

	emptyDir := t.TempDir()
	if _, _, err := resolveMigrationsFS(emptyDir, true); err == nil {
		t.Fatalf("resolveMigrationsFS(%q) succeeded on empty dir, want ErrNoSQLMigrations", emptyDir)
	}
	if _, _, err := resolveMigrationsFS("", true); err == nil {
		t.Fatal("resolveMigrationsFS explicit empty --dir succeeded, want error")
	}
	if _, _, err := resolveMigrationsFS("   ", true); err == nil {
		t.Fatal("resolveMigrationsFS explicit blank --dir succeeded, want error")
	}
}

func TestServerCommandsReadInjectedEnvironment(t *testing.T) {
	t.Parallel()

	cmd := newRootCmd(lookupIn(map[string]string{"BRONZE_LOG_LEVEL": "synthetic"}))
	cmd.SetArgs([]string{"migrate", "up"})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "synthetic") {
		t.Fatalf("bronze migrate up error = %v, want the injected log level refused", err)
	}
}

// runAPICommand runs "bronze things list extra" with run behind withAPI.
func runAPICommand(t *testing.T, vars map[string]string, run func(context.Context, *apiClient, *cobra.Command, []string) error) (stdout, stderr string, err error) {
	t.Helper()
	opts := &rootOptions{lookupEnv: lookupIn(vars)}
	root := &cobra.Command{Use: "bronze", SilenceUsage: true, SilenceErrors: true}
	things := &cobra.Command{Use: "things"}
	things.AddCommand(&cobra.Command{Use: "list", RunE: opts.withAPI(run)})
	root.AddCommand(things)

	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs([]string{"things", "list", "extra"})
	err = root.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

func TestWithAPIRunsCommand(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, answer(http.StatusOK, `{"id":"thing_1"}`))
	// API commands never load server settings, so the bad BRONZE_DB_MAX_CONNS must not matter.
	vars := map[string]string{"BRONZE_API_URL": server.URL, "BRONZE_API_KEY": testAPIKey, "BRONZE_DB_MAX_CONNS": "synthetic"}
	stdout, stderr, err := runAPICommand(t, vars, func(ctx context.Context, c *apiClient, cmd *cobra.Command, args []string) error {
		if !slices.Equal(args, []string{"extra"}) {
			t.Errorf("args = %v, want [extra]", args)
		}
		body, err := c.do(ctx, http.MethodGet, "/v1/things", nil, nil, nil)
		if err != nil {
			return err
		}
		return writeJSON(cmd.OutOrStdout(), body)
	})
	if err != nil || stdout != `{"id":"thing_1"}`+"\n" || stderr != "◎ Bronze  sandbox  things list\n" {
		t.Fatalf("stdout, stderr, error = %q, %q, %v", stdout, stderr, err)
	}

	stdout, stderr, err = runAPICommand(t, nil, func(context.Context, *apiClient, *cobra.Command, []string) error {
		t.Error("the command ran without a key")
		return nil
	})
	if err == nil || stdout != "" || stderr != "" {
		t.Fatalf("without a key: stdout, stderr, error = %q, %q, %v, want only an error", stdout, stderr, err)
	}
}

// Not parallel: signals reach the whole process.
func TestWithAPICancelsOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		_, _, err := runAPICommand(t, map[string]string{"BRONZE_API_KEY": testAPIKey}, func(ctx context.Context, _ *apiClient, _ *cobra.Command, _ []string) error {
			if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
				return err
			}
			<-ctx.Done()
			return nil
		})
		if err != nil {
			t.Errorf("%v: error = %v", sig, err)
		}
	}
}
