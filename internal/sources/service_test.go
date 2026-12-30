package sources

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/living-metal/bronze/internal/config"
)

const canary = "synthetic-canary"

func TestValidateSecret(t *testing.T) {
	t.Parallel()

	for _, good := range []string{"x", strings.Repeat("x", 1024), "two words", "clé"} {
		if err := validateSecret(config.Secret(good)); err != nil {
			t.Errorf("validateSecret(%q) error = %v", good, err)
		}
	}
	for name, bad := range map[string]string{
		"empty":                    "",
		"too long":                 strings.Repeat(canary, 65),
		"too long in bytes only":   strings.Repeat("é", 513),
		"leading space":            " " + canary,
		"trailing newline":         canary + "\n",
		"trailing no-break space":  canary + "\u00a0",
		"NUL":                      canary + "\x00" + canary,
		"newline":                  canary + "\n" + canary,
		"DEL":                      canary + "\x7f" + canary,
		"control character beyond": canary + "\u0085" + canary,
		"not UTF-8":                canary + "\xff" + canary,
		"damaged by a JSON parser": canary + "\ufffd" + canary,
	} {
		err := validateSecret(config.Secret(bad))
		if !errors.Is(err, ErrInvalidSource) || !strings.Contains(err.Error(), "signing_secret") {
			t.Errorf("%s: validateSecret() error = %v, want ErrInvalidSource naming signing_secret", name, err)
			continue
		}
		if strings.Contains(err.Error(), canary) {
			t.Errorf("%s: the error quotes the secret: %v", name, err)
		}
	}
}

func TestCreateSourceInputHidesTheSecret(t *testing.T) {
	t.Parallel()

	input := CreateSourceInput{Name: "Billing", Provider: "stripe", SigningSecret: canary}
	var logs strings.Builder
	slog.New(slog.NewJSONHandler(&logs, nil)).InfoContext(t.Context(), "create", slog.Any("input", input))
	slog.New(slog.NewTextHandler(&logs, nil)).InfoContext(t.Context(), "create", slog.Any("input", &input))
	out := fmt.Sprintf("%v %+v %#v %+v", input, input, input, &input) + logs.String()
	if strings.Contains(out, canary) {
		t.Errorf("CreateSourceInput leaks the secret through fmt or slog: %s", out)
	}
	if got := strings.Count(out, "Billing"); got != 6 {
		t.Errorf("the name appears %d times in %s, want 6", got, out)
	}
}
