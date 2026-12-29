package ingest

import (
	"bytes"
	"context"
	"encoding/hex"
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

	"github.com/living-metal/bronze/internal/config"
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

	// Rotation triggers immediate refresh, returns newer generation to concurrent
	// callers observing the old generation even inside cooldown, and throttles
	// repeat refreshes by callers already observing the refreshed generation.
	mu.Lock()
	activeCT = seal(secret2)
	mu.Unlock()

	refreshed, didRefresh, err := cache.RefreshIfAllowed(t.Context(), sourceID, got1.Generation)
	if err != nil || !didRefresh || !bytes.Equal(refreshed.PrimarySecret, secret2) {
		t.Fatalf("RefreshIfAllowed(1) = (didRefresh=%v, err=%v)", didRefresh, err)
	}

	// Second concurrent caller still holding got1.Generation gets the already-refreshed entry
	// during cooldown without issuing another DB query.
	callsBefore := calls.Load()
	fromNewerGen, didRefreshConcurrent, err := cache.RefreshIfAllowed(t.Context(), sourceID, got1.Generation)
	if err != nil || !didRefreshConcurrent || !bytes.Equal(fromNewerGen.PrimarySecret, secret2) {
		t.Fatalf("RefreshIfAllowed(stale gen during cooldown) = (didRefresh=%v, err=%v), want refreshed secret2", didRefreshConcurrent, err)
	}
	if calls.Load() != callsBefore {
		t.Fatalf("concurrent stale-gen refresh made %d extra DB calls, want 0", calls.Load()-callsBefore)
	}

	// Caller already observing refreshed.Generation is throttled during cooldown.
	_, didRefresh2, err := cache.RefreshIfAllowed(t.Context(), sourceID, refreshed.Generation)
	if err != nil || didRefresh2 {
		t.Fatalf("RefreshIfAllowed(2 inside cooldown) = (didRefresh=%v, err=%v), want (false, nil)", didRefresh2, err)
	}

	advance(6 * time.Second)
	_, didRefresh3, err := cache.RefreshIfAllowed(t.Context(), sourceID, refreshed.Generation)
	if err != nil || !didRefresh3 {
		t.Fatalf("RefreshIfAllowed(3 after cooldown) = (didRefresh=%v, err=%v), want (true, nil)", didRefresh3, err)
	}

	if _, _, err := cache.Get(t.Context(), uuid.Must(uuid.NewV7())); !errors.Is(err, ErrSourceNotFound) {
		t.Fatalf("Get(unknown) err = %v, want ErrSourceNotFound", err)
	}
}

func TestSourceCacheEvictionCapacityAndMultiKeyVersionConfig(t *testing.T) {
	t.Parallel()

	k1 := make([]byte, crypto.KeySize)
	k2 := make([]byte, crypto.KeySize)
	for i := range k1 {
		k1[i] = byte(0x31 + i)
		k2[i] = byte(0x61 + i)
	}

	cfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"BRONZE_ENCRYPTION_KEY":           hex.EncodeToString(k2),
			"BRONZE_ENCRYPTION_KEY_VERSION":   "2",
			"BRONZE_PREVIOUS_ENCRYPTION_KEYS": "1:" + hex.EncodeToString(k1),
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}

	krV1, err := crypto.NewSingleKeyring(1, hex.EncodeToString(k1))
	if err != nil {
		t.Fatalf("NewSingleKeyring(v1) error = %v", err)
	}
	krV2, err := crypto.NewKeyringFromConfig(cfg.EncryptionKeyVersion, cfg.EncryptionKey.Value(), cfg.PreviousEncryptionKeys.Value())
	if err != nil {
		t.Fatalf("NewKeyringFromConfig(v2+v1) error = %v", err)
	}

	tenantID := uuid.Must(uuid.NewV7())
	src1 := uuid.Must(uuid.NewV7())
	src2 := uuid.Must(uuid.NewV7())
	src3 := uuid.Must(uuid.NewV7())

	var (
		mu  sync.Mutex
		now = time.Unix(1700001000, 0)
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
		ctPrimary, verPrimary, encErr := krV2.Encrypt([]byte("primary_"+id.String()), crypto.SourceSecretAAD(tenantID, string(db.EnvLive), id, 2))
		if encErr != nil {
			return db.SourceContext{}, encErr
		}
		ctSecondary, verSecondary, encErr := krV1.Encrypt([]byte("secondary_"+id.String()), crypto.SourceSecretAAD(tenantID, string(db.EnvLive), id, 1))
		if encErr != nil {
			return db.SourceContext{}, encErr
		}
		return db.SourceContext{
			SourceID:                  id,
			TenantID:                  tenantID,
			Environment:               db.EnvLive,
			Provider:                  ProviderCustomHMAC,
			Status:                    "active",
			SigningSecretCiphertext:   ctPrimary,
			KeyVersion:                verPrimary,
			SecondarySecretCiphertext: ctSecondary,
			SecondaryKeyVersion:       &verSecondary,
			ReplayWindowSeconds:       300,
			Config:                    []byte(`{"signature_header":"X-Sig","timestamp_header":"X-Ts"}`),
		}, nil
	}

	cache, err := NewSourceCache(resolver, krV2, SourceCacheOptions{
		TTL:        30 * time.Second,
		MaxEntries: 2,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewSourceCache() error = %v", err)
	}

	got1, _, err := cache.Get(t.Context(), src1)
	if err != nil {
		t.Fatalf("Get(src1) error = %v", err)
	}
	if string(got1.PrimarySecret) != "primary_"+src1.String() || string(got1.SecondarySecret) != "secondary_"+src1.String() {
		t.Fatal("failed to decrypt v2 primary and v1 secondary signing secrets across master-key versions")
	}
	if got1.CustomConfig.SignatureHeader != "X-Sig" || got1.CustomConfig.TimestampHeader != "X-Ts" {
		t.Fatalf("pre-parsed CustomConfig = %+v", got1.CustomConfig)
	}

	advance(5 * time.Second)
	if _, _, err := cache.Get(t.Context(), src2); err != nil {
		t.Fatalf("Get(src2) error = %v", err)
	}
	advance(5 * time.Second)
	if _, _, err := cache.Get(t.Context(), src3); err != nil {
		t.Fatalf("Get(src3) error = %v", err)
	}

	// Capacity cap of 2 evicted oldest src1.
	cache.mu.RLock()
	sizeAfterCap := len(cache.entries)
	_, hasSrc1 := cache.entries[src1]
	cache.mu.RUnlock()
	if sizeAfterCap != 2 || hasSrc1 {
		t.Fatalf("cache size=%d hasSrc1=%v, want size=2 and src1 evicted", sizeAfterCap, hasSrc1)
	}

	// Advancing past TTL and pruning removes all expired entries.
	advance(40 * time.Second)
	pruned := cache.PruneExpired()
	if pruned != 2 {
		t.Fatalf("PruneExpired() = %d, want 2", pruned)
	}
	cache.mu.RLock()
	remaining := len(cache.entries)
	cache.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("remaining entries after prune = %d, want 0", remaining)
	}
}
