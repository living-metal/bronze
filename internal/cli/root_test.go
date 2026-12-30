package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
