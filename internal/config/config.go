// Package config loads and validates runtime configuration for the bronze binary.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const redactedValue = "[REDACTED]"

var postgresIdentifierPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// Secret wraps a sensitive string value so it is never leaked via slog, fmt,
// text, or JSON marshaling.
type Secret string

// Value returns the underlying raw secret value.
func (s Secret) Value() string {
	return string(s)
}

// IsEmpty reports whether the secret is unset or blank.
func (s Secret) IsEmpty() bool {
	return strings.TrimSpace(string(s)) == ""
}

// String implements fmt.Stringer with redaction.
func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return redactedValue
}

// GoString implements fmt.GoStringer with redaction.
func (s Secret) GoString() string {
	if s == "" {
		return `""`
	}
	return fmt.Sprintf("%q", redactedValue)
}

// LogValue implements slog.LogValuer with redaction.
func (s Secret) LogValue() slog.Value {
	if s == "" {
		return slog.StringValue("")
	}
	return slog.StringValue(redactedValue)
}

// MarshalText implements encoding.TextMarshaler with redaction.
func (s Secret) MarshalText() ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	return []byte(redactedValue), nil
}

// MarshalJSON implements json.Marshaler with redaction.
func (s Secret) MarshalJSON() ([]byte, error) {
	if s == "" {
		return json.Marshal("")
	}
	return json.Marshal(redactedValue)
}

// Config holds validated runtime configuration for bronze commands.
type Config struct {
	HTTPAddr            string
	ReadHeaderTimeout   time.Duration
	ReadTimeout         time.Duration
	WriteTimeout        time.Duration
	IdleTimeout         time.Duration
	ShutdownTimeout     time.Duration
	MaxIngestBodyBytes  int64
	MaxConcurrentIngest int
	IngestTimeout       time.Duration

	TenantAPIRateLimit    int
	TenantIngestRateLimit int // 0 turns the limit off

	LogLevel  string
	LogFormat string

	DatabaseURL         Secret
	MigratorDatabaseURL Secret
	DBSimpleProtocol    bool
	DBMaxConns          int32
	DBMinConns          int32

	RiverSchema              string
	RiverPollOnly            bool
	WorkerMaxWorkers         int
	WorkerDeliveryMaxWorkers int
	WorkerFetchCooldown      time.Duration
	WorkerJobTimeout         time.Duration
	WorkerRescueAfter        time.Duration

	DeliveryBreakerStore        string
	DeliveryBaseBackoff         time.Duration
	DeliveryMaxBackoff          time.Duration
	DeliveryMaxResponseBytes    int64
	DeliveryMaxCircuitDeferrals int
	DeliveryDeferralMaxJitter   time.Duration

	EncryptionKey          Secret
	EncryptionKeyVersion   int32
	PreviousEncryptionKeys Secret
	SourceCacheTTL         time.Duration
	SourceRefreshCooldown  time.Duration
}

const (
	defaultWorkerMaxWorkers         = 24
	defaultWorkerDeliveryMaxWorkers = 20
	// reservedWorkerConns keeps pool connections free for River's LISTEN connection,
	// job fetching, job completion and leader election.
	reservedWorkerConns = 4
)

// maxWorkersForPool returns the most job workers, across both queues, that a pool of maxConns
// can serve. Tiny pools still get one worker per queue so local setups start.
func maxWorkersForPool(maxConns int32) int {
	return max(2, int(maxConns)-reservedWorkerConns)
}

// Defaults returns a Config populated with safe local-development defaults.
func Defaults() Config {
	return Config{
		HTTPAddr:                    ":8080",
		ReadHeaderTimeout:           5 * time.Second,
		ReadTimeout:                 15 * time.Second,
		WriteTimeout:                30 * time.Second,
		IdleTimeout:                 60 * time.Second,
		ShutdownTimeout:             15 * time.Second,
		MaxIngestBodyBytes:          1 << 20, // 1 MiB
		MaxConcurrentIngest:         256,
		IngestTimeout:               5 * time.Second,
		TenantAPIRateLimit:          50,
		LogLevel:                    "info",
		LogFormat:                   "json",
		DBSimpleProtocol:            false,
		DBMaxConns:                  50,
		DBMinConns:                  2,
		RiverSchema:                 "river",
		RiverPollOnly:               false,
		WorkerMaxWorkers:            defaultWorkerMaxWorkers,
		WorkerDeliveryMaxWorkers:    defaultWorkerDeliveryMaxWorkers,
		WorkerFetchCooldown:         5 * time.Millisecond,
		WorkerJobTimeout:            1 * time.Minute,
		WorkerRescueAfter:           5 * time.Minute,
		DeliveryBreakerStore:        "memory",
		DeliveryBaseBackoff:         2 * time.Second,
		DeliveryMaxBackoff:          5 * time.Minute,
		DeliveryMaxResponseBytes:    4096,
		DeliveryMaxCircuitDeferrals: 10,
		DeliveryDeferralMaxJitter:   30 * time.Second,
		EncryptionKeyVersion:        1,
		SourceCacheTTL:              60 * time.Second,
		SourceRefreshCooldown:       5 * time.Second,
	}
}

// Load reads configuration using the provided environment lookup function.
func Load(lookup func(string) (string, bool)) (Config, error) {
	cfg := Defaults()

	if v, ok := lookupNonEmpty(lookup, "BRONZE_HTTP_ADDR"); ok {
		cfg.HTTPAddr = v
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_LOG_LEVEL"); ok {
		cfg.LogLevel = strings.ToLower(v)
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_LOG_FORMAT"); ok {
		cfg.LogFormat = strings.ToLower(v)
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_DATABASE_URL"); ok {
		cfg.DatabaseURL = Secret(v)
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_MIGRATOR_DATABASE_URL"); ok {
		cfg.MigratorDatabaseURL = Secret(v)
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_RIVER_SCHEMA"); ok {
		cfg.RiverSchema = v
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_DELIVERY_BREAKER_STORE"); ok {
		cfg.DeliveryBreakerStore = strings.ToLower(v)
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_ENCRYPTION_KEY"); ok {
		cfg.EncryptionKey = Secret(v)
	}
	if v, ok := lookupNonEmpty(lookup, "BRONZE_PREVIOUS_ENCRYPTION_KEYS"); ok {
		cfg.PreviousEncryptionKeys = Secret(v)
	}

	var err error
	if cfg.DBSimpleProtocol, err = parseBoolEnv(lookup, "BRONZE_DB_SIMPLE_PROTOCOL", cfg.DBSimpleProtocol); err != nil {
		return Config{}, err
	}
	if cfg.RiverPollOnly, err = parseBoolEnv(lookup, "BRONZE_RIVER_POLL_ONLY", cfg.RiverPollOnly); err != nil {
		return Config{}, err
	}
	if cfg.DBMaxConns, err = parseInt32Env(lookup, "BRONZE_DB_MAX_CONNS", cfg.DBMaxConns); err != nil {
		return Config{}, err
	}
	if cfg.DBMinConns, err = parseInt32Env(lookup, "BRONZE_DB_MIN_CONNS", cfg.DBMinConns); err != nil {
		return Config{}, err
	}
	if cfg.EncryptionKeyVersion, err = parseInt32Env(lookup, "BRONZE_ENCRYPTION_KEY_VERSION", cfg.EncryptionKeyVersion); err != nil {
		return Config{}, err
	}
	if cfg.MaxIngestBodyBytes, err = parseInt64Env(lookup, "BRONZE_MAX_INGEST_BODY_BYTES", cfg.MaxIngestBodyBytes); err != nil {
		return Config{}, err
	}
	if cfg.MaxConcurrentIngest, err = parseIntEnv(lookup, "BRONZE_MAX_CONCURRENT_INGEST", cfg.MaxConcurrentIngest); err != nil {
		return Config{}, err
	}
	if cfg.TenantAPIRateLimit, err = parseIntEnv(lookup, "BRONZE_TENANT_API_RATE_LIMIT", cfg.TenantAPIRateLimit); err != nil {
		return Config{}, err
	}
	if cfg.TenantIngestRateLimit, err = parseIntEnv(lookup, "BRONZE_TENANT_INGEST_RATE_LIMIT", cfg.TenantIngestRateLimit); err != nil {
		return Config{}, err
	}
	if cfg.WorkerMaxWorkers, err = parseIntEnv(lookup, "BRONZE_WORKER_MAX_WORKERS", cfg.WorkerMaxWorkers); err != nil {
		return Config{}, err
	}
	if cfg.WorkerDeliveryMaxWorkers, err = parseIntEnv(lookup, "BRONZE_WORKER_DELIVERY_MAX_WORKERS", cfg.WorkerDeliveryMaxWorkers); err != nil {
		return Config{}, err
	}
	fitDefaultWorkers(lookup, &cfg)
	if cfg.ReadHeaderTimeout, err = parseDurationEnv(lookup, "BRONZE_HTTP_READ_HEADER_TIMEOUT", cfg.ReadHeaderTimeout); err != nil {
		return Config{}, err
	}
	if cfg.ReadTimeout, err = parseDurationEnv(lookup, "BRONZE_HTTP_READ_TIMEOUT", cfg.ReadTimeout); err != nil {
		return Config{}, err
	}
	if cfg.WriteTimeout, err = parseDurationEnv(lookup, "BRONZE_HTTP_WRITE_TIMEOUT", cfg.WriteTimeout); err != nil {
		return Config{}, err
	}
	if cfg.IdleTimeout, err = parseDurationEnv(lookup, "BRONZE_HTTP_IDLE_TIMEOUT", cfg.IdleTimeout); err != nil {
		return Config{}, err
	}
	if cfg.ShutdownTimeout, err = parseDurationEnv(lookup, "BRONZE_SHUTDOWN_TIMEOUT", cfg.ShutdownTimeout); err != nil {
		return Config{}, err
	}
	if cfg.IngestTimeout, err = parseDurationEnv(lookup, "BRONZE_INGEST_TIMEOUT", cfg.IngestTimeout); err != nil {
		return Config{}, err
	}
	if cfg.WorkerFetchCooldown, err = parseDurationEnv(lookup, "BRONZE_WORKER_FETCH_COOLDOWN", cfg.WorkerFetchCooldown); err != nil {
		return Config{}, err
	}
	if cfg.WorkerJobTimeout, err = parseDurationEnv(lookup, "BRONZE_WORKER_JOB_TIMEOUT", cfg.WorkerJobTimeout); err != nil {
		return Config{}, err
	}
	if cfg.WorkerRescueAfter, err = parseDurationEnv(lookup, "BRONZE_WORKER_RESCUE_AFTER", cfg.WorkerRescueAfter); err != nil {
		return Config{}, err
	}
	if cfg.DeliveryBaseBackoff, err = parseDurationEnv(lookup, "BRONZE_DELIVERY_BASE_BACKOFF", cfg.DeliveryBaseBackoff); err != nil {
		return Config{}, err
	}
	if cfg.DeliveryMaxBackoff, err = parseDurationEnv(lookup, "BRONZE_DELIVERY_MAX_BACKOFF", cfg.DeliveryMaxBackoff); err != nil {
		return Config{}, err
	}
	if cfg.DeliveryMaxResponseBytes, err = parseInt64Env(lookup, "BRONZE_DELIVERY_MAX_RESPONSE_BYTES", cfg.DeliveryMaxResponseBytes); err != nil {
		return Config{}, err
	}
	if cfg.DeliveryMaxCircuitDeferrals, err = parseIntEnv(lookup, "BRONZE_DELIVERY_MAX_CIRCUIT_DEFERRALS", cfg.DeliveryMaxCircuitDeferrals); err != nil {
		return Config{}, err
	}
	if cfg.DeliveryDeferralMaxJitter, err = parseDurationEnv(lookup, "BRONZE_DELIVERY_DEFERRAL_MAX_JITTER", cfg.DeliveryDeferralMaxJitter); err != nil {
		return Config{}, err
	}
	if cfg.SourceCacheTTL, err = parseDurationEnv(lookup, "BRONZE_SOURCE_CACHE_TTL", cfg.SourceCacheTTL); err != nil {
		return Config{}, err
	}
	if cfg.SourceRefreshCooldown, err = parseDurationEnv(lookup, "BRONZE_SOURCE_REFRESH_COOLDOWN", cfg.SourceRefreshCooldown); err != nil {
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// fitDefaultWorkers shrinks worker counts the operator left unset so both queues fit the pool,
// which lets a serve-only deployment with a small pool still start. Explicit counts never change.
func fitDefaultWorkers(lookup func(string) (string, bool), cfg *Config) {
	limit := maxWorkersForPool(cfg.DBMaxConns)
	_, workersSet := lookupNonEmpty(lookup, "BRONZE_WORKER_MAX_WORKERS")
	_, deliverySet := lookupNonEmpty(lookup, "BRONZE_WORKER_DELIVERY_MAX_WORKERS")
	switch {
	case workersSet && deliverySet:
	case workersSet:
		cfg.WorkerDeliveryMaxWorkers = min(cfg.WorkerDeliveryMaxWorkers, max(1, limit-cfg.WorkerMaxWorkers))
	case deliverySet:
		cfg.WorkerMaxWorkers = min(cfg.WorkerMaxWorkers, max(1, limit-cfg.WorkerDeliveryMaxWorkers))
	default:
		if total := cfg.WorkerMaxWorkers + cfg.WorkerDeliveryMaxWorkers; total > limit {
			cfg.WorkerDeliveryMaxWorkers = max(1, limit*cfg.WorkerDeliveryMaxWorkers/total)
			cfg.WorkerMaxWorkers = limit - cfg.WorkerDeliveryMaxWorkers
		}
	}
}

// Validate checks configuration invariants and returns an error if invalid.
func (c Config) Validate() error {
	if strings.TrimSpace(c.HTTPAddr) == "" {
		return errors.New("BRONZE_HTTP_ADDR must not be empty")
	}
	if c.ReadHeaderTimeout <= 0 || c.ReadTimeout <= 0 || c.WriteTimeout <= 0 || c.IdleTimeout <= 0 || c.ShutdownTimeout <= 0 {
		return errors.New("HTTP and shutdown timeouts must be positive")
	}
	if c.MaxIngestBodyBytes <= 0 {
		return errors.New("BRONZE_MAX_INGEST_BODY_BYTES must be positive")
	}
	if c.MaxConcurrentIngest <= 0 {
		return errors.New("BRONZE_MAX_CONCURRENT_INGEST must be positive")
	}
	if c.IngestTimeout <= 0 {
		return errors.New("BRONZE_INGEST_TIMEOUT must be positive")
	}
	if c.TenantAPIRateLimit < 1 || c.TenantAPIRateLimit > 1000000 {
		return errors.New("BRONZE_TENANT_API_RATE_LIMIT must be between 1 and 1000000")
	}
	if c.TenantIngestRateLimit < 0 || c.TenantIngestRateLimit > 1000000 {
		return errors.New("BRONZE_TENANT_INGEST_RATE_LIMIT must be between 0 and 1000000")
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid BRONZE_LOG_LEVEL %q: must be debug, info, warn, or error", c.LogLevel)
	}
	switch strings.ToLower(c.LogFormat) {
	case "json", "text":
	default:
		return fmt.Errorf("invalid BRONZE_LOG_FORMAT %q: must be json or text", c.LogFormat)
	}
	if c.DBMaxConns <= 0 {
		return errors.New("BRONZE_DB_MAX_CONNS must be positive")
	}
	if c.DBMinConns < 0 || c.DBMinConns > c.DBMaxConns {
		return errors.New("BRONZE_DB_MIN_CONNS must be between 0 and BRONZE_DB_MAX_CONNS")
	}
	if !postgresIdentifierPattern.MatchString(c.RiverSchema) {
		return fmt.Errorf("invalid BRONZE_RIVER_SCHEMA %q: must match ^[a-z_][a-z0-9_]*$", c.RiverSchema)
	}
	if c.WorkerMaxWorkers <= 0 {
		return errors.New("BRONZE_WORKER_MAX_WORKERS must be positive")
	}
	if c.WorkerDeliveryMaxWorkers <= 0 {
		return errors.New("BRONZE_WORKER_DELIVERY_MAX_WORKERS must be positive")
	}
	// Subtract instead of adding the two counts, which could overflow.
	if limit := maxWorkersForPool(c.DBMaxConns); c.WorkerMaxWorkers > limit-c.WorkerDeliveryMaxWorkers {
		return fmt.Errorf("BRONZE_WORKER_MAX_WORKERS %d plus BRONZE_WORKER_DELIVERY_MAX_WORKERS %d must not exceed %d (BRONZE_DB_MAX_CONNS %d, with %d reserved for River)",
			c.WorkerMaxWorkers, c.WorkerDeliveryMaxWorkers, limit, c.DBMaxConns, reservedWorkerConns)
	}
	if c.WorkerFetchCooldown <= 0 {
		return errors.New("BRONZE_WORKER_FETCH_COOLDOWN must be positive")
	}
	if c.WorkerJobTimeout <= 0 {
		return errors.New("BRONZE_WORKER_JOB_TIMEOUT must be positive")
	}
	if c.WorkerRescueAfter <= c.WorkerJobTimeout {
		return errors.New("BRONZE_WORKER_RESCUE_AFTER must be greater than BRONZE_WORKER_JOB_TIMEOUT")
	}
	switch c.DeliveryBreakerStore {
	case "memory", "postgres":
	default:
		return fmt.Errorf("invalid BRONZE_DELIVERY_BREAKER_STORE %q: must be memory or postgres", c.DeliveryBreakerStore)
	}
	if c.DeliveryBaseBackoff <= 0 {
		return errors.New("BRONZE_DELIVERY_BASE_BACKOFF must be positive")
	}
	if c.DeliveryMaxBackoff < c.DeliveryBaseBackoff {
		return errors.New("BRONZE_DELIVERY_MAX_BACKOFF must be at least BRONZE_DELIVERY_BASE_BACKOFF")
	}
	if c.DeliveryMaxResponseBytes < 256 || c.DeliveryMaxResponseBytes > 4096 {
		return errors.New("BRONZE_DELIVERY_MAX_RESPONSE_BYTES must be between 256 and 4096")
	}
	if c.DeliveryMaxCircuitDeferrals < 1 || c.DeliveryMaxCircuitDeferrals > 1000 {
		return errors.New("BRONZE_DELIVERY_MAX_CIRCUIT_DEFERRALS must be between 1 and 1000")
	}
	if c.DeliveryDeferralMaxJitter < 0 || c.DeliveryDeferralMaxJitter > 5*time.Minute {
		return errors.New("BRONZE_DELIVERY_DEFERRAL_MAX_JITTER must be between 0s and 5m")
	}
	if c.EncryptionKeyVersion <= 0 {
		return errors.New("BRONZE_ENCRYPTION_KEY_VERSION must be positive")
	}
	if c.SourceCacheTTL <= 0 {
		return errors.New("BRONZE_SOURCE_CACHE_TTL must be positive")
	}
	if c.SourceRefreshCooldown <= 0 {
		return errors.New("BRONZE_SOURCE_REFRESH_COOLDOWN must be positive")
	}
	return nil
}

func lookupNonEmpty(lookup func(string) (string, bool), key string) (string, bool) {
	v, ok := lookup(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

func parseBoolEnv(lookup func(string) (string, bool), key string, fallback bool) (bool, error) {
	v, ok := lookupNonEmpty(lookup, key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid boolean for %s: %w", key, err)
	}
	return parsed, nil
}

func parseIntEnv(lookup func(string) (string, bool), key string, fallback int) (int, error) {
	v, ok := lookupNonEmpty(lookup, key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid int for %s: %w", key, err)
	}
	return parsed, nil
}

func parseInt32Env(lookup func(string) (string, bool), key string, fallback int32) (int32, error) {
	v, ok := lookupNonEmpty(lookup, key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(v, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid int32 for %s: %w", key, err)
	}
	return int32(parsed), nil
}

func parseInt64Env(lookup func(string) (string, bool), key string, fallback int64) (int64, error) {
	v, ok := lookupNonEmpty(lookup, key)
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid int64 for %s: %w", key, err)
	}
	return parsed, nil
}

func parseDurationEnv(lookup func(string) (string, bool), key string, fallback time.Duration) (time.Duration, error) {
	v, ok := lookupNonEmpty(lookup, key)
	if !ok {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration for %s: %w", key, err)
	}
	return parsed, nil
}
