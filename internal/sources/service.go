// Package sources manages webhook sources and their providers' signing secrets.
package sources

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/queue"
)

const (
	defaultReplayWindowSeconds = 300
	maxReplayWindowSeconds     = 86400
)

// MaxSecretBytes is the longest signing secret that a source can have.
const MaxSecretBytes = 1024

var (
	// ErrSourceNotFound indicates the source does not exist within the caller's tenant and environment.
	ErrSourceNotFound = errors.New("source not found")
	// ErrInvalidSource indicates source input or list parameters that no source may have.
	ErrInvalidSource = errors.New("invalid source")
	// ErrNameTaken indicates another source in the tenant and environment has the name.
	ErrNameTaken = errors.New("another source already has this name")
	// ErrRotationInProgress indicates the previous secret is still accepted, so another rotation would drop it.
	ErrRotationInProgress = errors.New("a secret rotation is already in progress; finish it before rotating again. " +
		"If the provider does not sign with the current secret, pause the source, finish the rotation, rotate to the secret it signs with now, finish again, then resume")
	// ErrReceiptsQueued indicates a change to how events are identified while accepted webhooks still depend on it.
	ErrReceiptsQueued = errors.New("webhooks from this source are still being processed; pause the source, wait and try again")
)

// SourceRecord is a source's current configuration. It never carries signing secret material.
type SourceRecord struct {
	ID                  uuid.UUID         `json:"id" format:"uuid" doc:"Unique UUIDv7 identifier of the source."`
	TenantID            uuid.UUID         `json:"tenant_id" format:"uuid" doc:"Owning tenant UUID."`
	Environment         string            `json:"environment" enum:"sandbox,live" doc:"Execution environment (sandbox or live)."`
	Name                string            `json:"name" doc:"Human-readable source name, unique per tenant and environment."`
	Provider            string            `json:"provider" doc:"Provider adapter that verifies and reads the webhooks."`
	Status              string            `json:"status" enum:"active,paused,disabled" doc:"Source status. Only active sources accept webhooks."`
	Config              ledger.JSONObject `json:"config" doc:"Provider-specific settings."`
	ReplayWindowSeconds int32             `json:"replay_window_seconds" doc:"Maximum age of a signed webhook timestamp in seconds."`
	KeyVersion          int32             `json:"key_version" doc:"Encryption key version protecting the current signing secret."`
	HasSecondarySecret  bool              `json:"has_secondary_secret" doc:"True while the previous signing secret is still accepted."`
	SecretRotatedAt     *time.Time        `json:"secret_rotated_at,omitempty" doc:"UTC timestamp of the latest signing secret rotation."`
	IngestPath          string            `json:"ingest_path" doc:"Path of the webhook endpoint to register with the provider."`
	CreatedAt           time.Time         `json:"created_at" doc:"UTC timestamp when the source was created."`
	UpdatedAt           time.Time         `json:"updated_at" doc:"UTC timestamp when the source was last updated."`
}

// CreateSourceInput describes a new source. A zero ReplayWindowSeconds means 300, an empty Config means {}.
type CreateSourceInput struct {
	Name                string
	Provider            string
	Config              json.RawMessage
	ReplayWindowSeconds int32
	SigningSecret       config.Secret
}

// UpdateSourceInput carries PATCH semantics: nil fields keep their current value.
type UpdateSourceInput struct {
	Name                *string
	Config              *json.RawMessage
	ReplayWindowSeconds *int32
}

// SourceFilter specifies the optional exact filters and keyset pagination for ListSources.
type SourceFilter struct {
	Name   *string
	Status *string
	Cursor *ledger.Cursor
	Limit  int
}

// SourcePage is a cursor-paginated slice of sources.
type SourcePage struct {
	Data       []SourceRecord `json:"data" doc:"Page of sources ordered by created_at DESC, id DESC."`
	NextCursor string         `json:"next_cursor,omitempty" doc:"Opaque cursor token to fetch the next page when has_more is true."`
	HasMore    bool           `json:"has_more" doc:"True when additional matching records exist beyond this page."`
}

// Service is the tenant-scoped source management interface used by HTTP API handlers.
type Service interface {
	CreateSource(ctx context.Context, tc db.TenantContext, input CreateSourceInput) (SourceRecord, error)
	GetSource(ctx context.Context, tc db.TenantContext, id uuid.UUID) (SourceRecord, error)
	ListSources(ctx context.Context, tc db.TenantContext, filter SourceFilter) (SourcePage, error)
	UpdateSource(ctx context.Context, tc db.TenantContext, id uuid.UUID, input UpdateSourceInput) (SourceRecord, error)
	SetSourceStatus(ctx context.Context, tc db.TenantContext, id uuid.UUID, status string) (SourceRecord, error)
	RotateSourceSecret(ctx context.Context, tc db.TenantContext, id uuid.UUID, secret config.Secret) (SourceRecord, error)
	FinishSourceRotation(ctx context.Context, tc db.TenantContext, id uuid.UUID) (SourceRecord, error)
}

// PostgresService implements Service against PostgreSQL under bronze_app RLS via db.WithTenantTx.
type PostgresService struct {
	pool                *pgxpool.Pool
	keyring             *crypto.Keyring
	registry            *adapter.Registry
	receiptsQueuedQuery string
}

var _ Service = (*PostgresService)(nil)

// NewPostgresService constructs a tenant-scoped source management service.
func NewPostgresService(pool *pgxpool.Pool, keyring *crypto.Keyring, registry *adapter.Registry, riverSchema string) (*PostgresService, error) {
	if pool == nil {
		return nil, errors.New("postgres pool must not be nil")
	}
	if keyring == nil {
		return nil, errors.New("keyring must not be nil")
	}
	if registry == nil {
		return nil, errors.New("adapter registry must not be nil")
	}
	if riverSchema == "" {
		return nil, errors.New("river schema must not be empty")
	}
	return &PostgresService{
		pool:     pool,
		keyring:  keyring,
		registry: registry,
		// No args @> filter: its index also covers a day of finished jobs, and intake waits while this runs.
		receiptsQueuedQuery: `SELECT EXISTS (
  SELECT 1 FROM ` + pgx.Identifier{riverSchema, "river_job"}.Sanitize() + `
  WHERE state IN ('available', 'pending', 'retryable', 'running', 'scheduled')
    AND kind = $1 AND args->>'source_id' = $2
)`,
	}, nil
}

// CreateSource persists an active source with its signing secret encrypted.
func (s *PostgresService) CreateSource(ctx context.Context, tc db.TenantContext, input CreateSourceInput) (SourceRecord, error) {
	name, err := normalizeName(input.Name)
	if err != nil {
		return SourceRecord{}, err
	}
	replayWindow := cmp.Or(input.ReplayWindowSeconds, defaultReplayWindowSeconds)
	if windowErr := validateReplayWindow(replayWindow); windowErr != nil {
		return SourceRecord{}, windowErr
	}
	cfg, err := s.normalizeConfig(input.Provider, input.Config)
	if err != nil {
		return SourceRecord{}, err
	}
	id, err := db.NewID()
	if err != nil {
		return SourceRecord{}, err
	}
	ciphertext, keyVersion, err := s.encryptSecret(tc, id, input.SigningSecret)
	if err != nil {
		return SourceRecord{}, err
	}

	var record SourceRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if lockErr := lockNames(txCtx, q, tc); lockErr != nil {
			return lockErr
		}
		if nameErr := checkNameFree(txCtx, q, tc, name, id); nameErr != nil {
			return nameErr
		}
		row, insErr := q.CreateSource(txCtx, sqlcgen.CreateSourceParams{
			ID:                      id,
			TenantID:                tc.TenantID,
			Environment:             string(tc.Environment),
			Name:                    name,
			Provider:                input.Provider,
			Status:                  "active",
			SigningSecretCiphertext: ciphertext,
			KeyVersion:              keyVersion,
			ReplayWindowSeconds:     replayWindow,
			Config:                  cfg,
		})
		if insErr != nil {
			return fmt.Errorf("insert source: %w", insErr)
		}
		record = mapSource(sqlcgen.GetSourceByIDRow(row))
		return s.validateConfig(row.Provider, row.Config)
	}); txErr != nil {
		return SourceRecord{}, fmt.Errorf("create source: %w", txErr)
	}
	return record, nil
}

// GetSource fetches one source within tc, returning ErrSourceNotFound when absent.
func (s *PostgresService) GetSource(ctx context.Context, tc db.TenantContext, id uuid.UUID) (SourceRecord, error) {
	var record SourceRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var getErr error
		record, getErr = loadSource(txCtx, sqlcgen.New(tx), id)
		return getErr
	}); txErr != nil {
		return SourceRecord{}, fmt.Errorf("get source %s: %w", id, txErr)
	}
	return record, nil
}

// ListSources returns a cursor-paginated page of sources within tc, newest first.
func (s *PostgresService) ListSources(ctx context.Context, tc db.TenantContext, filter SourceFilter) (SourcePage, error) {
	limit, err := ledger.NormalizePageLimit(filter.Limit)
	if err != nil {
		return SourcePage{}, fmt.Errorf("%w: %w", ErrInvalidSource, err)
	}
	params := sqlcgen.ListSourcesParams{
		TenantID:    tc.TenantID,
		Environment: string(tc.Environment),
		Status:      filter.Status,
		PageLimit:   int32(limit + 1), //nolint:gosec // G115: capped by NormalizePageLimit.
	}
	if filter.Name != nil {
		name, nameErr := normalizeName(*filter.Name)
		if nameErr != nil {
			return SourcePage{}, nameErr
		}
		params.Name = &name
	}
	if filter.Status != nil {
		if statusErr := validateStatus(*filter.Status); statusErr != nil {
			return SourcePage{}, statusErr
		}
	}
	if filter.Cursor != nil {
		if filter.Cursor.Time.IsZero() || filter.Cursor.ID == uuid.Nil {
			return SourcePage{}, ledger.ErrInvalidCursor
		}
		params.CursorTime, params.CursorID = &filter.Cursor.Time, &filter.Cursor.ID
	}

	var rows []sqlcgen.ListSourcesRow
	if txErr := db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		var qErr error
		rows, qErr = sqlcgen.New(tx).ListSources(txCtx, params)
		return qErr
	}); txErr != nil {
		return SourcePage{}, fmt.Errorf("list sources: %w", txErr)
	}

	var page SourcePage
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		page.HasMore, page.NextCursor = true, ledger.EncodeCursor(last.CreatedAt, last.ID)
	}
	page.Data = make([]SourceRecord, len(rows)) // an empty page encodes as [], not null
	for i := range rows {
		page.Data[i] = mapSource(sqlcgen.GetSourceByIDRow(rows[i]))
	}
	return page, nil
}

// UpdateSource applies input to the source. It returns ErrReceiptsQueued for a config that would read event
// IDs or types differently while accepted webhooks are unprocessed, because normalization would reject them.
func (s *PostgresService) UpdateSource(ctx context.Context, tc db.TenantContext, id uuid.UUID, input UpdateSourceInput) (SourceRecord, error) {
	if input.Name != nil {
		name, err := normalizeName(*input.Name)
		if err != nil {
			return SourceRecord{}, err
		}
		input.Name = &name
	}
	if input.ReplayWindowSeconds != nil {
		if err := validateReplayWindow(*input.ReplayWindowSeconds); err != nil {
			return SourceRecord{}, err
		}
	}

	var record SourceRecord
	if txErr := db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		if input.Name != nil { // always before the row lock, so that changes cannot deadlock
			if err := lockNames(txCtx, q, tc); err != nil {
				return err
			}
		}
		source, err := lockSource(txCtx, q, id)
		if err != nil {
			return err
		}
		params := sqlcgen.UpdateSourceSettingsParams{
			ID:                  id,
			Name:                source.Name,
			Config:              source.Config,
			ReplayWindowSeconds: source.ReplayWindowSeconds,
		}
		if input.Name != nil {
			if nameErr := checkNameFree(txCtx, q, tc, *input.Name, id); nameErr != nil {
				return nameErr
			}
			params.Name = *input.Name
		}
		if input.Config != nil {
			if params.Config, err = s.normalizeConfig(source.Provider, *input.Config); err != nil {
				return err
			}
		}
		if input.ReplayWindowSeconds != nil {
			params.ReplayWindowSeconds = *input.ReplayWindowSeconds
		}
		if _, updErr := q.UpdateSourceSettings(txCtx, params); updErr != nil {
			return fmt.Errorf("persist source: %w", updErr)
		}
		if record, err = loadSource(txCtx, q, id); err != nil {
			return err
		}

		if input.Config == nil {
			return nil
		}
		stored := json.RawMessage(record.Config)
		if cfgErr := s.validateConfig(source.Provider, stored); cfgErr != nil {
			return cfgErr
		}
		if sameIdentity(source.Provider, source.Config, stored) {
			return nil
		}
		var queued bool
		if qErr := tx.QueryRow(txCtx, s.receiptsQueuedQuery, queue.NormalizeRawEventKind, id.String()).Scan(&queued); qErr != nil {
			return fmt.Errorf("look for queued receipts: %w", qErr)
		}
		if queued {
			return ErrReceiptsQueued
		}
		return nil
	}); txErr != nil {
		return SourceRecord{}, fmt.Errorf("update source %s: %w", id, txErr)
	}
	return record, nil
}

// SetSourceStatus activates, pauses or disables a source.
func (s *PostgresService) SetSourceStatus(ctx context.Context, tc db.TenantContext, id uuid.UUID, status string) (SourceRecord, error) {
	if err := validateStatus(status); err != nil {
		return SourceRecord{}, err
	}
	record, err := s.changeSource(ctx, tc, id, func(txCtx context.Context, q *sqlcgen.Queries, _ sqlcgen.GetSourceByIDForUpdateRow) error {
		_, updErr := q.UpdateSourceStatus(txCtx, sqlcgen.UpdateSourceStatusParams{ID: id, Status: status})
		return updErr
	})
	if err != nil {
		return SourceRecord{}, fmt.Errorf("set source %s status: %w", id, err)
	}
	return record, nil
}

// RotateSourceSecret makes secret the current signing secret and keeps accepting the previous one until
// FinishSourceRotation. It returns ErrRotationInProgress while an earlier rotation is unfinished.
func (s *PostgresService) RotateSourceSecret(ctx context.Context, tc db.TenantContext, id uuid.UUID, secret config.Secret) (SourceRecord, error) {
	ciphertext, keyVersion, err := s.encryptSecret(tc, id, secret)
	if err != nil {
		return SourceRecord{}, err
	}
	record, err := s.changeSource(ctx, tc, id, func(txCtx context.Context, q *sqlcgen.Queries, source sqlcgen.GetSourceByIDForUpdateRow) error {
		if source.SecondaryKeyVersion != nil {
			return ErrRotationInProgress
		}
		_, rotErr := q.RotateSourceSecrets(txCtx, sqlcgen.RotateSourceSecretsParams{
			ID:                      id,
			SigningSecretCiphertext: ciphertext,
			KeyVersion:              keyVersion,
		})
		return rotErr
	})
	if err != nil {
		return SourceRecord{}, fmt.Errorf("rotate source %s secret: %w", id, err)
	}
	return record, nil
}

// FinishSourceRotation stops accepting the previous signing secret. Without one, it changes nothing.
func (s *PostgresService) FinishSourceRotation(ctx context.Context, tc db.TenantContext, id uuid.UUID) (SourceRecord, error) {
	record, err := s.changeSource(ctx, tc, id, func(txCtx context.Context, q *sqlcgen.Queries, source sqlcgen.GetSourceByIDForUpdateRow) error {
		if source.SecondaryKeyVersion == nil {
			return nil
		}
		_, clearErr := q.ClearSecondarySourceSecret(txCtx, id)
		return clearErr
	})
	if err != nil {
		return SourceRecord{}, fmt.Errorf("finish source %s rotation: %w", id, err)
	}
	return record, nil
}

// changeSource runs change on the locked source and returns the source as stored afterwards.
func (s *PostgresService) changeSource(ctx context.Context, tc db.TenantContext, id uuid.UUID,
	change func(ctx context.Context, q *sqlcgen.Queries, source sqlcgen.GetSourceByIDForUpdateRow) error,
) (record SourceRecord, err error) {
	err = db.WithTenantTx(ctx, s.pool, tc, func(txCtx context.Context, tx pgx.Tx) error {
		q := sqlcgen.New(tx)
		source, txErr := lockSource(txCtx, q, id)
		if txErr != nil {
			return txErr
		}
		if chErr := change(txCtx, q, source); chErr != nil {
			return chErr
		}
		record, txErr = loadSource(txCtx, q, id)
		return txErr
	})
	return record, err
}

func (s *PostgresService) encryptSecret(tc db.TenantContext, sourceID uuid.UUID, secret config.Secret) (ciphertext []byte, keyVersion int32, err error) {
	if vErr := validateSecret(secret); vErr != nil {
		return nil, 0, vErr
	}
	plaintext := []byte(secret.Value())
	defer clear(plaintext)

	aad := crypto.SourceSecretAAD(tc.TenantID, string(tc.Environment), sourceID, s.keyring.ActiveVersion())
	ciphertext, keyVersion, err = s.keyring.Encrypt(plaintext, aad)
	if err != nil {
		return nil, 0, fmt.Errorf("encrypt source signing secret: %w", err)
	}
	return ciphertext, keyVersion, nil
}

// validateConfig runs before a config is written, for a clear error, and again on what was stored: PostgreSQL
// reorders keys, so a config with both "mapping" and "Mapping" can read differently than it was sent.
func (s *PostgresService) validateConfig(provider string, cfg json.RawMessage) error {
	if err := s.registry.ValidateSource(provider, cfg); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSource, err)
	}
	if provider == adapter.ProviderCustomHMAC {
		// Intake still honors one stored earlier, although the source then shows a window that is not in use.
		if parsed, err := customhmac.ParseAndValidateConfig(cfg); err == nil && parsed.HasCustomReplayWindow {
			return fmt.Errorf("%w: config must not contain replay_window_seconds; set the source's own replay_window_seconds instead", ErrInvalidSource)
		}
	}
	return nil
}

// normalizeConfig validates raw for provider and returns the form to write.
func (s *PostgresService) normalizeConfig(provider string, raw json.RawMessage) (json.RawMessage, error) {
	if err := s.validateConfig(provider, raw); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(`{}`), nil
	}
	return raw, nil
}

func normalizeName(raw string) (string, error) {
	name, err := domain.NormalizeName(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidSource, err)
	}
	return name, nil
}

func validateReplayWindow(seconds int32) error {
	if seconds < 1 || seconds > maxReplayWindowSeconds {
		return fmt.Errorf("%w: replay_window_seconds must be between 1 and %d", ErrInvalidSource, maxReplayWindowSeconds)
	}
	return nil
}

func validateStatus(status string) error {
	switch status {
	case "active", "paused", "disabled":
		return nil
	default:
		return fmt.Errorf("%w: status must be active, paused or disabled", ErrInvalidSource)
	}
}

// validateSecret rejects what is most likely a copying mistake. Its errors never quote the secret.
func validateSecret(secret config.Secret) error {
	value := secret.Value()
	if value == "" || len(value) > MaxSecretBytes {
		return fmt.Errorf("%w: signing_secret must be 1 to %d bytes", ErrInvalidSource, MaxSecretBytes)
	}
	if strings.ContainsRune(value, utf8.RuneError) { // Go's JSON decoder puts it in place of bytes that are not UTF-8
		return fmt.Errorf("%w: signing_secret must be valid UTF-8 text", ErrInvalidSource)
	}
	if strings.TrimSpace(value) != value || strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("%w: signing_secret must not have surrounding whitespace or control characters", ErrInvalidSource)
	}
	return nil
}

// sameIdentity reports whether two stored configs read event IDs and types the same way.
func sameIdentity(provider string, before, after json.RawMessage) bool {
	if provider != adapter.ProviderCustomHMAC {
		return bytes.Equal(before, after) // JSONB has one text form per value
	}
	oldConfig, oldErr := customhmac.ParseAndValidateConfig(before)
	newConfig, newErr := customhmac.ParseAndValidateConfig(after)
	if oldErr != nil || newErr != nil {
		return false
	}
	oldID, oldType := oldConfig.IdentityPaths()
	newID, newType := newConfig.IdentityPaths()
	return oldID == newID && oldType == newType
}

// lockNames serializes creates and renames in tc until the transaction ends.
func lockNames(ctx context.Context, q *sqlcgen.Queries, tc db.TenantContext) error {
	if err := q.LockSourceNames(ctx, sqlcgen.LockSourceNamesParams{
		TenantID: tc.TenantID.String(), Environment: string(tc.Environment),
	}); err != nil {
		return fmt.Errorf("lock source names: %w", err)
	}
	return nil
}

// checkNameFree returns ErrNameTaken when a source other than id has name. The caller must hold lockNames.
func checkNameFree(ctx context.Context, q *sqlcgen.Queries, tc db.TenantContext, name string, id uuid.UUID) error {
	taken, err := q.SourceNameTaken(ctx, sqlcgen.SourceNameTakenParams{
		TenantID: tc.TenantID, Environment: string(tc.Environment), Name: name, ExceptID: id,
	})
	if err != nil {
		return fmt.Errorf("check source name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}

func lockSource(ctx context.Context, q *sqlcgen.Queries, id uuid.UUID) (sqlcgen.GetSourceByIDForUpdateRow, error) {
	source, err := q.GetSourceByIDForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return source, ErrSourceNotFound
	}
	if err != nil {
		return source, fmt.Errorf("lock source: %w", err)
	}
	return source, nil
}

func loadSource(ctx context.Context, q *sqlcgen.Queries, id uuid.UUID) (SourceRecord, error) {
	source, err := q.GetSourceByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return SourceRecord{}, ErrSourceNotFound
	}
	if err != nil {
		return SourceRecord{}, fmt.Errorf("load source: %w", err)
	}
	return mapSource(source), nil
}

func mapSource(r sqlcgen.GetSourceByIDRow) SourceRecord {
	record := SourceRecord{
		ID:                  r.ID,
		TenantID:            r.TenantID,
		Environment:         r.Environment,
		Name:                r.Name,
		Provider:            r.Provider,
		Status:              r.Status,
		Config:              ledger.JSONObject(r.Config),
		ReplayWindowSeconds: r.ReplayWindowSeconds,
		KeyVersion:          r.KeyVersion,
		HasSecondarySecret:  r.SecondaryKeyVersion != nil,
		IngestPath:          "/v1/ingest/" + r.ID.String(),
		CreatedAt:           r.CreatedAt.UTC(),
		UpdatedAt:           r.UpdatedAt.UTC(),
	}
	if r.SecretRotatedAt != nil {
		rotatedAt := r.SecretRotatedAt.UTC()
		record.SecretRotatedAt = &rotatedAt
	}
	return record
}
