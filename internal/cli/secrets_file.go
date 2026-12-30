package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// secretLine is one line of a --secrets-out file.
type secretLine struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Secret string `json:"secret"`
}

// secretsFile receives one-time secrets as they arrive.
type secretsFile struct {
	file *os.File
}

// createSecretsFile creates path for its owner only. It refuses an existing file or symlink.
func createSecretsFile(path string) (*secretsFile, error) {
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create secrets file: %w", err)
	}
	return &secretsFile{file: file}, nil
}

// append writes one JSON line and syncs it, so a later failure cannot lose it.
func (f *secretsFile) append(line secretLine) error {
	if err := json.NewEncoder(f.file).Encode(line); err != nil { //nolint:gosec // G117: this file exists to hold the secret.
		return fmt.Errorf("write secrets file: %w", err)
	}
	if err := f.file.Sync(); err != nil {
		return fmt.Errorf("sync secrets file: %w", err)
	}
	return nil
}

// close closes the file and removes it when nothing was written.
func (f *secretsFile) close() error {
	info, err := f.file.Stat()
	if err == nil && info.Size() == 0 {
		err = os.Remove(f.file.Name())
	}
	return errors.Join(err, f.file.Close())
}
