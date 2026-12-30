package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Not parallel: the umask belongs to the whole process.
func TestSecretsFileModeIgnoresUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.jsonl")
	defer syscall.Umask(syscall.Umask(0))
	file, err := createSecretsFile(path)
	if err != nil {
		t.Fatalf("createSecretsFile() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode() != 0o600 {
		t.Errorf("file info = %v, %v, want mode 0600", info, err)
	}
	if err := file.close(); err != nil {
		t.Errorf("close() error = %v", err)
	}
}

func TestSecretsFileRefusesExistingPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link, dangling, missing := filepath.Join(dir, "link"), filepath.Join(dir, "dangling"), filepath.Join(dir, "missing")
	if err := errors.Join(os.Symlink(existing, link), os.Symlink(missing, dangling)); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{existing, link, dangling} {
		if _, err := createSecretsFile(path); !errors.Is(err, fs.ErrExist) {
			t.Errorf("createSecretsFile(%s) error = %v, want fs.ErrExist", filepath.Base(path), err)
		}
	}
	if got, err := os.ReadFile(existing); err != nil || string(got) != "keep" {
		t.Errorf("existing file = %q, %v, want it untouched", got, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("dangling symlink target: error = %v, want it not created", err)
	}
}

func TestSecretsFileKeepsOnlyWrittenSecrets(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "secrets.jsonl")
	empty, err := createSecretsFile(path)
	if err != nil {
		t.Fatalf("createSecretsFile() error = %v", err)
	}
	if closeErr := empty.close(); closeErr != nil {
		t.Errorf("close() of an empty file error = %v", closeErr)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("empty file after close: error = %v, want it removed", statErr)
	}

	written, err := createSecretsFile(path)
	if err != nil {
		t.Fatalf("createSecretsFile() error = %v", err)
	}
	for _, line := range []secretLine{
		{Type: "api_key", ID: "key_1", Name: "ops", Secret: "synthetic-1"},
		{Type: "api_key", ID: "key_2", Name: "line\nbreak", Secret: "synthetic-2"},
	} {
		if appendErr := written.append(line); appendErr != nil {
			t.Errorf("append() error = %v", appendErr)
		}
	}
	if closeErr := written.close(); closeErr != nil {
		t.Errorf("close() of a written file error = %v", closeErr)
	}
	want := `{"type":"api_key","id":"key_1","name":"ops","secret":"synthetic-1"}` + "\n" +
		`{"type":"api_key","id":"key_2","name":"line\nbreak","secret":"synthetic-2"}` + "\n"
	if got, readErr := os.ReadFile(path); readErr != nil || string(got) != want {
		t.Errorf("file = %q, %v, want %q", got, readErr, want)
	}
}
