package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/singleflight"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
)

const (
	defaultSourceLoadTimeout = 5 * time.Second
	defaultMaxCacheEntries   = 1024
)

// ErrSourceNotFound indicates no active or paused source exists for the given ID.
var ErrSourceNotFound = errors.New("webhook source not found")

// SourceResolver loads source metadata from persistent storage.
type SourceResolver func(ctx context.Context, sourceID uuid.UUID) (db.SourceContext, error)

// CachedSource holds resolved source metadata together with decrypted signing
// secrets kept strictly in memory. Sensitive byte slices are redacted from logs/fmt/JSON.
type CachedSource struct {
	Context         db.SourceContext `json:"context"`
	PrimarySecret   []byte           `json:"-"`
	SecondarySecret []byte           `json:"-"`
	Generation      uint64           `json:"-"`
}

// String implements fmt.Stringer without leaking decrypted signing secrets.
func (cs CachedSource) String() string {
	return fmt.Sprintf("CachedSource{%s, has_secondary=%t}", cs.Context, len(cs.SecondarySecret) > 0)
}

// GoString implements fmt.GoStringer without leaking decrypted signing secrets.
func (cs CachedSource) GoString() string {
	return cs.String()
}

// LogValue implements slog.LogValuer without leaking decrypted signing secrets.
func (cs CachedSource) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("context", cs.Context),
		slog.Bool("has_secondary_secret", len(cs.SecondarySecret) > 0),
	)
}

func cloneCachedSource(cs CachedSource) CachedSource {
	cloned := cs
	cloned.PrimarySecret = bytes.Clone(cs.PrimarySecret)
	cloned.SecondarySecret = bytes.Clone(cs.SecondarySecret)
	cloned.Context.SigningSecretCiphertext = bytes.Clone(cs.Context.SigningSecretCiphertext)
	cloned.Context.SecondarySecretCiphertext = bytes.Clone(cs.Context.SecondarySecretCiphertext)
	cloned.Context.Config = bytes.Clone(cs.Context.Config)
	if cs.Context.SecondaryKeyVersion != nil {
		v := *cs.Context.SecondaryKeyVersion
		cloned.Context.SecondaryKeyVersion = &v
	}
	return cloned
}

func wipeCachedSource(cs *CachedSource) {
	if cs == nil {
		return
	}
	clear(cs.PrimarySecret)
	clear(cs.SecondarySecret)
	cs.PrimarySecret = nil
	cs.SecondarySecret = nil
}

type cacheEntry struct {
	source      CachedSource
	expiresAt   time.Time
	lastRefresh time.Time
	gen         uint64
}

// SourceCacheOptions configures the in-memory TTL + singleflight source cache.
type SourceCacheOptions struct {
	TTL             time.Duration
	RefreshCooldown time.Duration
	LoadTimeout     time.Duration
	MaxEntries      int
	Now             func() time.Time
	// Registry selects the provider adapters used by a Service built on this cache.
	// Nil means NewBuiltinRegistry().
	Registry *adapter.Registry
}

// SourceCache caches decrypted source metadata in memory with TTL expiration,
// bounded capacity, expired-secret eviction, singleflight request coalescing,
// generation-ordered writes and per-source rate-limited refresh on HMAC mismatch.
type SourceCache struct {
	resolver        SourceResolver
	keyring         *crypto.Keyring
	ttl             time.Duration
	refreshCooldown time.Duration
	loadTimeout     time.Duration
	maxEntries      int
	now             func() time.Time
	registry        *adapter.Registry

	mu         sync.RWMutex
	entries    map[uuid.UUID]*cacheEntry
	refreshing map[uuid.UUID]bool
	nextGen    uint64
	sf         singleflight.Group
}

// NewSourceCache constructs a SourceCache backed by resolver and keyring.
func NewSourceCache(resolver SourceResolver, keyring *crypto.Keyring, opts SourceCacheOptions) (*SourceCache, error) {
	if resolver == nil {
		return nil, errors.New("source resolver must not be nil")
	}
	if keyring == nil {
		return nil, errors.New("encryption keyring must not be nil")
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	cooldown := opts.RefreshCooldown
	if cooldown <= 0 {
		cooldown = 5 * time.Second
	}
	loadTimeout := opts.LoadTimeout
	if loadTimeout <= 0 {
		loadTimeout = defaultSourceLoadTimeout
	}
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxCacheEntries
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	registry := opts.Registry
	if registry == nil {
		var err error
		if registry, err = NewBuiltinRegistry(); err != nil {
			return nil, err
		}
	}

	return &SourceCache{
		resolver:        resolver,
		keyring:         keyring,
		ttl:             ttl,
		refreshCooldown: cooldown,
		loadTimeout:     loadTimeout,
		maxEntries:      maxEntries,
		now:             nowFn,
		registry:        registry,
		entries:         make(map[uuid.UUID]*cacheEntry),
		refreshing:      make(map[uuid.UUID]bool),
	}, nil
}

// Get returns source metadata from cache if fresh, otherwise loads and decrypts
// it via singleflight. The bool return indicates whether the result came from cache.
func (c *SourceCache) Get(ctx context.Context, sourceID uuid.UUID) (CachedSource, bool, error) {
	now := c.now()

	c.mu.RLock()
	entry, ok := c.entries[sourceID]
	if ok && now.Before(entry.expiresAt) {
		src := cloneCachedSource(entry.source)
		c.mu.RUnlock()
		return src, true, nil
	}
	c.mu.RUnlock()

	if ok {
		// Evict expired entry and wipe plaintext secret material before reloading.
		c.mu.Lock()
		if existing, exists := c.entries[sourceID]; exists && !now.Before(existing.expiresAt) {
			wipeCachedSource(&existing.source)
			delete(c.entries, sourceID)
		}
		c.mu.Unlock()
	}

	src, err := c.loadSingleflight(ctx, "load:"+sourceID.String(), sourceID, false)
	if err != nil {
		return CachedSource{}, false, err
	}
	return cloneCachedSource(src), false, nil
}

// RefreshIfAllowed performs a rate-limited DB reload for sourceID after an HMAC
// mismatch on a cached entry. If another concurrent request has already refreshed
// the cache past observedGen, the newer entry is returned immediately with didRefresh=true
// even while the refresh cooldown is active.
func (c *SourceCache) RefreshIfAllowed(ctx context.Context, sourceID uuid.UUID, observedGen uint64) (CachedSource, bool, error) {
	now := c.now()

	c.mu.Lock()
	if entry, ok := c.entries[sourceID]; ok && entry.gen > observedGen && now.Before(entry.expiresAt) {
		src := cloneCachedSource(entry.source)
		c.mu.Unlock()
		return src, true, nil
	}
	if !c.refreshing[sourceID] {
		if entry, ok := c.entries[sourceID]; ok && !entry.lastRefresh.IsZero() && now.Sub(entry.lastRefresh) < c.refreshCooldown {
			c.mu.Unlock()
			return CachedSource{}, false, nil
		}
		c.refreshing[sourceID] = true
		if entry, ok := c.entries[sourceID]; ok {
			entry.lastRefresh = now
		}
	}
	c.mu.Unlock()

	src, err := c.loadSingleflight(ctx, "refresh:"+sourceID.String(), sourceID, true)
	if err != nil {
		return CachedSource{}, false, err
	}
	return cloneCachedSource(src), true, nil
}

// ForceRefresh reloads sourceID from storage after a proven database revision mismatch,
// bypassing the unauthenticated signature-mismatch cooldown while still coalescing
// concurrent reloads via singleflight.
func (c *SourceCache) ForceRefresh(ctx context.Context, sourceID uuid.UUID, observedGen uint64) (CachedSource, error) {
	now := c.now()

	c.mu.RLock()
	if entry, ok := c.entries[sourceID]; ok && entry.gen > observedGen && now.Before(entry.expiresAt) {
		src := cloneCachedSource(entry.source)
		c.mu.RUnlock()
		return src, nil
	}
	c.mu.RUnlock()

	src, err := c.loadSingleflight(ctx, "force:"+sourceID.String(), sourceID, false)
	if err != nil {
		return CachedSource{}, err
	}
	return cloneCachedSource(src), nil
}

// Evict removes sourceID from cache and zeroes its plaintext signing secrets if
// its cached generation is at most maxGen (or unconditionally when maxGen == 0).
func (c *SourceCache) Evict(sourceID uuid.UUID, maxGen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.entries[sourceID]; ok && (maxGen == 0 || existing.gen <= maxGen) {
		wipeCachedSource(&existing.source)
		delete(c.entries, sourceID)
	}
}

// PruneExpired removes all expired entries and zeroes their plaintext secrets.
func (c *SourceCache) PruneExpired() int {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictExpiredLocked(now)
}

// StartBackgroundPruner starts a lightweight background ticker that periodically
// evicts and zeroes expired cached secrets even when the server is idle.
// Call the returned stop function (or cancel ctx) to terminate the goroutine cleanly.
func (c *SourceCache) StartBackgroundPruner(ctx context.Context, interval time.Duration) func() {
	if interval <= 0 {
		interval = min(max(c.ttl/2, 5*time.Second), 30*time.Second)
	}
	pruneCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-pruneCtx.Done():
				return
			case <-ticker.C:
				c.PruneExpired()
			}
		}
	}()
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
	}
}

func (c *SourceCache) evictExpiredLocked(now time.Time) int {
	removed := 0
	for id, entry := range c.entries {
		if !now.Before(entry.expiresAt) {
			wipeCachedSource(&entry.source)
			delete(c.entries, id)
			removed++
		}
	}
	return removed
}

func (c *SourceCache) enforceCapacityLocked(keepID uuid.UUID) {
	for len(c.entries) > c.maxEntries {
		var (
			victimID  uuid.UUID
			victimExp time.Time
			found     bool
		)
		for id, entry := range c.entries {
			if id == keepID {
				continue
			}
			if !found || entry.expiresAt.Before(victimExp) {
				victimID = id
				victimExp = entry.expiresAt
				found = true
			}
		}
		if !found {
			break
		}
		wipeCachedSource(&c.entries[victimID].source)
		delete(c.entries, victimID)
	}
}

func (c *SourceCache) loadSingleflight(ctx context.Context, sfKey string, sourceID uuid.UUID, isRefresh bool) (CachedSource, error) {
	ch := c.sf.DoChan(sfKey, func() (any, error) {
		defer func() {
			c.mu.Lock()
			c.sf.Forget(sfKey)
			if isRefresh {
				delete(c.refreshing, sourceID)
			}
			c.mu.Unlock()
		}()

		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.loadTimeout)
		defer cancel()

		return c.loadAndCache(loadCtx, sourceID, isRefresh)
	})

	select {
	case <-ctx.Done():
		return CachedSource{}, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return CachedSource{}, res.Err
		}
		src, ok := res.Val.(CachedSource)
		if !ok {
			return CachedSource{}, errors.New("unexpected singleflight result type")
		}
		return src, nil
	}
}

func (c *SourceCache) loadAndCache(ctx context.Context, sourceID uuid.UUID, markRefresh bool) (CachedSource, error) {
	c.mu.Lock()
	c.nextGen++
	fetchGen := c.nextGen
	c.mu.Unlock()

	sc, err := c.resolver(ctx, sourceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			c.mu.Lock()
			if existing, ok := c.entries[sourceID]; ok && existing.gen <= fetchGen {
				wipeCachedSource(&existing.source)
				delete(c.entries, sourceID)
			}
			c.mu.Unlock()
			return CachedSource{}, ErrSourceNotFound
		}
		return CachedSource{}, fmt.Errorf("load source %s: %w", sourceID, err)
	}

	cached, err := decryptAndPrepareSource(sc, c.keyring, c.registry, fetchGen)
	if err != nil {
		return CachedSource{}, err
	}

	now := c.now()
	c.mu.Lock()
	c.evictExpiredLocked(now)

	if prev, exists := c.entries[sourceID]; exists && prev.gen > fetchGen {
		snapshot := cloneCachedSource(prev.source)
		wipeCachedSource(&cached)
		c.mu.Unlock()
		return snapshot, nil
	}

	lastRefresh := time.Time{}
	if prev, exists := c.entries[sourceID]; exists {
		lastRefresh = prev.lastRefresh
		wipeCachedSource(&prev.source)
	}
	if cached.Context.Status == "paused" {
		// Not stored, so the first webhook after a resume is served without waiting for the TTL.
		delete(c.entries, sourceID)
		c.mu.Unlock()
		wipeCachedSource(&cached)
		return cached, nil
	}
	if markRefresh {
		lastRefresh = now
	}
	c.entries[sourceID] = &cacheEntry{
		source:      cached,
		expiresAt:   now.Add(c.ttl),
		lastRefresh: lastRefresh,
		gen:         fetchGen,
	}
	c.enforceCapacityLocked(sourceID)
	// Clone while holding c.mu so concurrent eviction/replacement wiping
	// c.entries[sourceID].source can never mutate slices returned to singleflight waiters.
	snapshot := cloneCachedSource(cached)
	c.mu.Unlock()

	return snapshot, nil
}

func decryptAndPrepareSource(sc db.SourceContext, keyring *crypto.Keyring, registry *adapter.Registry, gen uint64) (CachedSource, error) {
	if sc.Provider == ProviderCustomHMAC {
		// An unregistered provider is reported by Service.Ingest as ErrUnsupportedProvider.
		if a, err := registry.Get(sc.Provider); err == nil {
			if cfgErr := a.ValidateConfig(sc.Config); cfgErr != nil {
				return CachedSource{}, fmt.Errorf("validate source custom_hmac config: %w", cfgErr)
			}
		}
	}

	primaryAAD := crypto.SourceSecretAAD(sc.TenantID, string(sc.Environment), sc.SourceID, sc.KeyVersion)
	primary, err := keyring.Decrypt(sc.KeyVersion, sc.SigningSecretCiphertext, primaryAAD)
	if err != nil {
		return CachedSource{}, fmt.Errorf("decrypt primary signing secret: %w", err)
	}

	var secondary []byte
	if len(sc.SecondarySecretCiphertext) > 0 && sc.SecondaryKeyVersion != nil {
		secondaryAAD := crypto.SourceSecretAAD(sc.TenantID, string(sc.Environment), sc.SourceID, *sc.SecondaryKeyVersion)
		secondary, err = keyring.Decrypt(*sc.SecondaryKeyVersion, sc.SecondarySecretCiphertext, secondaryAAD)
		if err != nil {
			clear(primary)
			return CachedSource{}, fmt.Errorf("decrypt secondary signing secret: %w", err)
		}
	}

	return CachedSource{
		Context:         sc,
		PrimarySecret:   primary,
		SecondarySecret: secondary,
		Generation:      gen,
	}, nil
}
