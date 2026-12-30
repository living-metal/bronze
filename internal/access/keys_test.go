package access_test

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/access"
)

func TestCreateKeyResultHidesTheKey(t *testing.T) {
	t.Parallel()

	const canary = "synthetic-api-key"
	result := access.CreateKeyResult{Key: access.KeyRecord{ID: uuid.Must(uuid.NewV7())}, APIKey: canary}

	var logs strings.Builder
	slog.New(slog.NewJSONHandler(&logs, nil)).InfoContext(t.Context(), "created", slog.Any("result", result))
	slog.New(slog.NewTextHandler(&logs, nil)).InfoContext(t.Context(), "created", slog.Any("result", &result))
	out := fmt.Sprintf("%v %+v %#v %v", result, result, result, &result) + logs.String()
	if strings.Contains(out, canary) {
		t.Errorf("CreateKeyResult leaks the key through fmt or slog: %s", out)
	}
	if got := strings.Count(out, result.Key.ID.String()); got != 6 {
		t.Errorf("the key's ID appears %d times in %s, want 6", got, out)
	}
}
