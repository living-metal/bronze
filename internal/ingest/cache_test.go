package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
)

func TestSourceCacheSingleflightRefreshAndRedaction(t *testing.T) {
	t.Parallel()

	masterKey := make([]byte, crypto.KeySize)
	for i := range masterKey {
		masterKey[i] = byte(0x11 + i)
	}
	kr, err := crypto.NewKeyring(1, map[int32][]byte{1: masterKey})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	secret1 := []byte("synthetic_cache_secret_v1")
	secret2 := []byte("synthetic_cache_secret_v2")

	seal := func(plain []byte) []byte {
		aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), sourceID, 1)
		ct, _, encErr := kr.Encrypt(plain, aad)
		if encErr != nil {
			t.Fatalf("Encrypt() error = %v", encErr)
		}
		return ct
	}

	var (
		mu       sync.Mutex
		activeCT = seal(secret1)
		calls    atomic.Int32
		now      = time.Unix(1700000000, 0)
	)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	resolver := func(_ context.Context, id uuid.UUID) (db.SourceContext, error) {
		calls.Add(1)
		if id != sourceID {
			return db.SourceContext{}, pgx.ErrNoRows
		}
		mu.Lock()
		ct := bytes.Clone(activeCT)
		mu.Unlock()
		return db.SourceContext{
			SourceID:                sourceID,
			TenantID:                tenantID,
			Environment:             db.EnvLive,
			Provider:                ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: ct,
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		}, nil
	}

	cache, err := NewSourceCache(resolver, kr, SourceCacheOptions{
		TTL:             60 * time.Second,
		RefreshCooldown: 5 * time.Second,
		Now:             nowFn,
	})
	if err != nil {
		t.Fatalf("NewSourceCache() error = %v", err)
	}

	// First fetch misses cache; second hits cache.
	got1, fromCache1, err := cache.Get(t.Context(), sourceID)
	if err != nil || fromCache1 || !bytes.Equal(got1.PrimarySecret, secret1) {
		t.Fatalf("first Get = (fromCache=%v, err=%v)", fromCache1, err)
	}
	got2, fromCache2, err := cache.Get(t.Context(), sourceID)
	if err != nil || !fromCache2 || !bytes.Equal(got2.PrimarySecret, secret1) {
		t.Fatalf("second Get = (fromCache=%v, err=%v)", fromCache2, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls.Load())
	}

	// Redaction check on CachedSource.
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cached source", slog.Any("source", got1))
	encoded, err := json.Marshal(got1)
	if err != nil {
		t.Fatalf("json.Marshal(CachedSource) error = %v", err)
	}
	for _, out := range []string{logBuf.String(), got1.String(), fmt.Sprintf("%#v", got1), string(encoded)} {
		if strings.Contains(out, "synthetic_cache_secret") {
			t.Fatalf("CachedSource leaked secret: %s", out)
		}
	}

	// Rotation triggers immediate refresh, then throttles repeat refresh inside cooldown.
	mu.Lock()
	activeCT = seal(secret2)
	mu.Unlock()

	refreshed, didRefresh, err := cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || !didRefresh || !bytes.Equal(refreshed.PrimarySecret, secret2) {
		t.Fatalf("RefreshIfAllowed(1) = (didRefresh=%v, err=%v)", didRefresh, err)
	}
	_, didRefresh2, err := cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || didRefresh2 {
		t.Fatalf("RefreshIfAllowed(2 inside cooldown) = (didRefresh=%v, err=%v), want (false, nil)", didRefresh2, err)
	}

	advance(6 * time.Second)
	_, didRefresh3, err := cache.RefreshIfAllowed(t.Context(), sourceID)
	if err != nil || !didRefresh3 {
		t.Fatalf("RefreshIfAllowed(3 after cooldown) = (didRefresh=%v, err=%v), want (true, nil)", didRefresh3, err)
	}

	if _, _, err := cache.Get(t.Context(), uuid.Must(uuid.NewV7())); !errors.Is(err, ErrSourceNotFound) {
		t.Fatalf("Get(unknown) err = %v, want ErrSourceNotFound", err)
	}
}
