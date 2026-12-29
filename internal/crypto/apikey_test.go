package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestAPIKeyGenerationParsingAndHashing(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		env        string
		wantPrefix string
	}{
		{env: "live", wantPrefix: "brz_live_"},
		{env: "sandbox", wantPrefix: "brz_test_"},
	} {
		plaintext, prefix, salt, hash, err := GenerateAPIKey(tc.env)
		if err != nil {
			t.Fatalf("GenerateAPIKey(%q) error = %v", tc.env, err)
		}
		if !strings.HasPrefix(prefix, tc.wantPrefix) {
			t.Fatalf("prefix = %q, want prefix %q", prefix, tc.wantPrefix)
		}
		if !strings.HasPrefix(plaintext, prefix+"_") {
			t.Fatalf("plaintext does not start with %q_", prefix)
		}
		if len(salt) != apiKeySaltBytes || len(hash) != 32 {
			t.Fatalf("unexpected salt=%d hash=%d lengths", len(salt), len(hash))
		}

		parsedPrefix, err := ParseAPIKeyPrefix(plaintext)
		if err != nil || parsedPrefix != prefix {
			t.Fatalf("ParseAPIKeyPrefix() = (%q, %v), want (%q, nil)", parsedPrefix, err, prefix)
		}
		if !bytes.Equal(HashAPIKey(salt, plaintext), hash) {
			t.Fatal("HashAPIKey mismatch for generated plaintext")
		}
		expectedMAC := hmac.New(sha256.New, salt)
		_, _ = expectedMAC.Write([]byte(plaintext))
		if !bytes.Equal(hash, expectedMAC.Sum(nil)) {
			t.Fatal("HashAPIKey does not match keyed HMAC-SHA-256(salt, plaintext)")
		}
		if bytes.Equal(HashAPIKey(salt, plaintext+"x"), hash) {
			t.Fatal("HashAPIKey matched mutated plaintext")
		}
		altSalt := append([]byte(nil), salt...)
		altSalt[0] ^= 0xff
		if bytes.Equal(HashAPIKey(altSalt, plaintext), hash) {
			t.Fatal("HashAPIKey matched different salt")
		}
	}

	if _, _, _, _, err := GenerateAPIKey("staging"); err == nil {
		t.Fatal("expected error for invalid environment")
	}

	badTokens := []string{
		"",
		"   ",
		"other_live_11111111_aaaaaaaaaaaa",
		"brz_prod_11111111_aaaaaaaaaaaa",
		"brz_live_aaa_aaaaaaaaaaaa",
		"brz_live_11111111111111111_aaaaaaaaaaaa",
		"brz_live_1111_aaaa",
		"brz_live_1111-2222_aaaaaaaaaaaa",
		"brz_live_11111111_aaaa bbbb",
		" brz_live_11111111_aaaaaaaaaaaa",
	}
	for _, tok := range badTokens {
		if _, err := ParseAPIKeyPrefix(tok); !errors.Is(err, ErrInvalidAPIKeyFormat) {
			t.Fatalf("ParseAPIKeyPrefix(%q) = %v, want ErrInvalidAPIKeyFormat", tok, err)
		}
	}
}
