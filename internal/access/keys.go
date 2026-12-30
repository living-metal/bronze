// Package access manages tenants and their scoped API keys.
package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ledger"
)

const (
	minExpiresIn = time.Minute
	maxExpiresIn = 10 * 365 * 24 * time.Hour
)

var (
	// ErrKeyNotFound indicates the key does not exist within the caller's tenant and environment.
	ErrKeyNotFound = errors.New("api key not found")
	// ErrInvalidKey indicates key settings that no key may have, or that would let the new key outlive its creator.
	ErrInvalidKey = errors.New("invalid api key request")
	// ErrScopeNotHeld indicates a grant of a scope that the creating key does not hold.
	ErrScopeNotHeld = errors.New("the creating key does not hold the scope")
	// ErrCreatorInactive indicates the creating key was revoked or has expired since it was authenticated.
	ErrCreatorInactive = errors.New("the creating key is revoked or expired")
	// ErrOutcomeUnknown indicates PostgreSQL gave no clear answer, so the key may exist. Its plaintext is lost.
	ErrOutcomeUnknown = errors.New("the api key may have been created")
)

// KeyRecord describes an API key. It never carries the plaintext, salt or hash.
type KeyRecord struct {
	ID             uuid.UUID  `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the key."`
	TenantID       uuid.UUID  `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment    string     `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	Name           string     `json:"name" doc:"Human-readable key name."`
	KeyPrefix      string     `json:"key_prefix" doc:"Public first part of the key."`
	Scopes         []string   `json:"scopes" doc:"Scopes the key holds. admin implies read, ingest and replay, but not payload."`
	CreatedByKeyID *uuid.UUID `json:"created_by_key_id,omitempty" format:"uuid" doc:"Key that created this one. Absent for keys created on the server host."`
	ExpiresAt      *time.Time `json:"expires_at,omitempty" doc:"UTC timestamp when the key expires. Absent means it never expires."`
	RevokedAt      *time.Time `json:"revoked_at,omitempty" doc:"UTC timestamp when the key was revoked."`
	CreatedAt      time.Time  `json:"created_at" doc:"UTC timestamp when the key was created."`
}

// CreateKeyInput describes a new key. A zero ExpiresIn means the key never expires.
type CreateKeyInput struct {
	Name      string
	Scopes    []string
	ExpiresIn time.Duration
}

// CreateKeyResult is the only value that ever carries the plaintext key.
type CreateKeyResult struct {
	Key    KeyRecord `json:"key" doc:"Created key."`
	APIKey string    `json:"api_key" doc:"Plaintext API key, shown only once."`
}

// String implements fmt.Stringer without exposing the plaintext key.
func (r CreateKeyResult) String() string {
	return fmt.Sprintf("CreateKeyResult{key_id=%s api_key=[REDACTED]}", r.Key.ID)
}

// GoString implements fmt.GoStringer without exposing the plaintext key.
func (r CreateKeyResult) GoString() string { return r.String() }

// LogValue implements slog.LogValuer without exposing the plaintext key.
func (r CreateKeyResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// KeyPage is a cursor-paginated slice of keys.
type KeyPage struct {
	Data       []KeyRecord `json:"data" doc:"Page of keys ordered by created_at DESC, id DESC."`
	NextCursor string      `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool        `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// KeyService is the tenant-scoped API key management interface used by HTTP API handlers.
type KeyService interface {
	CreateKey(ctx context.Context, creator db.AuthenticatedAPIKey, input CreateKeyInput) (CreateKeyResult, error)
	ListKeys(ctx context.Context, tc db.TenantContext, cursor *ledger.Cursor, limit int) (KeyPage, error)
	RevokeKey(ctx context.Context, tc db.TenantContext, id uuid.UUID) (KeyRecord, error)
}

// PostgresKeyService implements KeyService against PostgreSQL under bronze_app RLS via db.WithTenantTx.
type PostgresKeyService struct {
	pool *pgxpool.Pool
}

var _ KeyService = (*PostgresKeyService)(nil)

// NewPostgresKeyService constructs a tenant-scoped API key service.
func NewPostgresKeyService(pool *pgxpool.Pool) (*PostgresKeyService, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	return &PostgresKeyService{pool: pool}, nil
}

// CreateKey creates a key in the creator's tenant and environment. The new key can hold only scopes
// the creator holds and cannot outlive it. The returned plaintext cannot be retrieved again.
func (s *PostgresKeyService) CreateKey(ctx context.Context, creator db.AuthenticatedAPIKey, input CreateKeyInput) (CreateKeyResult, error) {
	params, plaintext, err := newKey(creator.TenantContext(), input)
	if err != nil {
		return CreateKeyResult{}, fmt.Errorf("create api key: %w", err)
	}
	params.CreatedByKeyID = &creator.APIKeyID

	var record KeyRecord
	if txErr := db.WithTenantTx(ctx, s.pool, creator.TenantContext(), func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		stored, lockErr := q.LockAPIKeyForGrant(txCtx, creator.APIKeyID)
		if errors.Is(lockErr, pgx.ErrNoRows) {
			return ErrCreatorInactive
		}
		if lockErr != nil {
			return fmt.Errorf("lock creating api key: %w", lockErr)
		}
		creator.Scopes = stored.Scopes // the caller's copy was read before the lock
		for _, scope := range params.Scopes {
			if !creator.HasScope(scope) {
				return fmt.Errorf("%w %q", ErrScopeNotHeld, scope)
			}
		}
		if stored.ExpiresAt != nil && (params.ExpiresAt == nil || params.ExpiresAt.After(*stored.ExpiresAt)) {
			return fmt.Errorf("%w: the new key must expire by %s, when the key that creates it expires",
				ErrInvalidKey, stored.ExpiresAt.UTC().Format(time.RFC3339))
		}

		row, insErr := q.CreateAPIKey(txCtx, params)
		if insErr != nil {
			return fmt.Errorf("insert api key: %w", insErr)
		}
		record = mapKey(sqlcgen.GetAPIKeyByIDRow(row))
		return nil
	}); txErr != nil {
		return CreateKeyResult{}, fmt.Errorf("create api key: %w", txErr)
	}
	return CreateKeyResult{Key: record, APIKey: plaintext}, nil
}

// ListKeys returns a cursor-paginated page of keys within tc, newest first, revoked and expired ones included.
func (s *PostgresKeyService) ListKeys(ctx context.Context, tc db.TenantContext, cursor *ledger.Cursor, limit int) (KeyPage, error) {
	limit, err := ledger.NormalizePageLimit(limit)
	if err != nil {
		return KeyPage{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	params := sqlcgen.ListAPIKeysParams{
		TenantID:    tc.TenantID,
		Environment: string(tc.Environment),
		PageLimit:   int32(limit + 1), //nolint:gosec // G115: capped by NormalizePageLimit.
	}
	if cursor != nil {
		if cursor.Time.IsZero() || cursor.ID == uuid.Nil {
			return KeyPage{}, ledger.ErrInvalidCursor
		}
		params.CursorTime, params.CursorID = &cursor.Time, &cursor.ID
	}

	var rows []sqlcgen.ListAPIKeysRow
	if txErr := db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		rows, qErr = sqlcgen.New(tx).ListAPIKeys(txCtx, params)
		return qErr
	}); txErr != nil {
		return KeyPage{}, fmt.Errorf("list api keys: %w", txErr)
	}

	var page KeyPage
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		page.HasMore, page.NextCursor = true, ledger.EncodeCursor(last.CreatedAt, last.ID)
	}
	page.Data = make([]KeyRecord, len(rows)) // an empty page encodes as [], not null
	for i := range rows {
		page.Data[i] = mapKey(sqlcgen.GetAPIKeyByIDRow(rows[i]))
	}
	return page, nil
}

// RevokeKey revokes a key for good. Revoking it again changes nothing and returns the same record.
// It waits for a grant the key is making, so once it returns the key can create no other.
func (s *PostgresKeyService) RevokeKey(ctx context.Context, tc db.TenantContext, id uuid.UUID) (KeyRecord, error) {
	var record KeyRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		// No row means the key is already revoked or missing, and the load below tells which.
		if _, revErr := q.RevokeAPIKey(txCtx, id); revErr != nil && !errors.Is(revErr, pgx.ErrNoRows) {
			return revErr
		}
		row, getErr := q.GetAPIKeyByID(txCtx, id)
		if errors.Is(getErr, pgx.ErrNoRows) {
			return ErrKeyNotFound
		}
		if getErr != nil {
			return fmt.Errorf("load api key: %w", getErr)
		}
		record = mapKey(row)
		return nil
	}); txErr != nil {
		return KeyRecord{}, fmt.Errorf("revoke api key %s: %w", id, txErr)
	}
	return record, nil
}

// newKey validates input and generates a key for tc. Its errors never quote a scope, which could be a pasted key.
func newKey(tc db.TenantContext, input CreateKeyInput) (params sqlcgen.CreateAPIKeyParams, plaintext string, err error) {
	name, err := domain.NormalizeName(input.Name)
	if err != nil {
		return params, "", fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	scopes := slices.Compact(slices.Sorted(slices.Values(input.Scopes)))
	known := []string{db.ScopeAdmin, db.ScopeRead, db.ScopeIngest, db.ScopeReplay, db.ScopePayload}
	if len(scopes) == 0 || slices.ContainsFunc(scopes, func(scope string) bool { return !slices.Contains(known, scope) }) {
		return params, "", fmt.Errorf("%w: scopes must be one or more of admin, read, ingest, replay and payload", ErrInvalidKey)
	}
	if input.ExpiresIn != 0 && (input.ExpiresIn < minExpiresIn || input.ExpiresIn > maxExpiresIn) {
		return params, "", fmt.Errorf("%w: expiry must be between 1 minute and 3650 days from now", ErrInvalidKey)
	}

	id, err := db.NewID()
	if err != nil {
		return params, "", err
	}
	plaintext, prefix, salt, hash, err := crypto.GenerateAPIKey(string(tc.Environment))
	if err != nil {
		return params, "", err
	}
	params = sqlcgen.CreateAPIKeyParams{
		ID:          id,
		TenantID:    tc.TenantID,
		Environment: string(tc.Environment),
		Name:        name,
		KeyPrefix:   prefix,
		KeySalt:     salt,
		KeyHash:     hash,
		Scopes:      scopes,
	}
	if input.ExpiresIn != 0 {
		expiresAt := time.Now().UTC().Add(input.ExpiresIn)
		params.ExpiresAt = &expiresAt
	}
	return params, plaintext, nil
}

func mapKey(r sqlcgen.GetAPIKeyByIDRow) KeyRecord {
	return KeyRecord{
		ID:             r.ID,
		TenantID:       r.TenantID,
		Environment:    r.Environment,
		Name:           r.Name,
		KeyPrefix:      r.KeyPrefix,
		Scopes:         r.Scopes,
		CreatedByKeyID: r.CreatedByKeyID,
		ExpiresAt:      utc(r.ExpiresAt),
		RevokedAt:      utc(r.RevokedAt),
		CreatedAt:      r.CreatedAt.UTC(),
	}
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
