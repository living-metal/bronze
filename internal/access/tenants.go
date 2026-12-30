package access

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/domain"
)

const (
	tenantActive = "active"

	uniqueViolation = "23505"
)

var (
	// ErrInvalidTenant indicates a tenant slug or name that violates tenant constraints.
	ErrInvalidTenant = errors.New("invalid tenant")
	// ErrTenantNotFound indicates no tenant has the slug.
	ErrTenantNotFound = errors.New("tenant not found")
	// ErrTenantSuspended indicates a tenant whose keys cannot be used.
	ErrTenantSuspended = errors.New("tenant is suspended")
	// ErrSlugTaken indicates another tenant already has the slug.
	ErrSlugTaken = errors.New("tenant slug is already taken")
)

// tenantSlugPattern mirrors the CHECK constraint on public.tenants.
var tenantSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`)

// TenantRecord describes a tenant.
type TenantRecord struct {
	ID     uuid.UUID
	Slug   string
	Name   string
	Status string
}

// CreateTenant creates an active tenant. It runs on a bronze_migrator pool.
func CreateTenant(ctx context.Context, migrator *pgxpool.Pool, slug, name string) (TenantRecord, error) {
	if !tenantSlugPattern.MatchString(slug) {
		return TenantRecord{}, fmt.Errorf("create tenant: %w: slug must be 3 to 64 lowercase letters, digits or hyphens, and start and end with a letter or digit", ErrInvalidTenant)
	}
	name, err := domain.NormalizeName(name)
	if err != nil {
		return TenantRecord{}, fmt.Errorf("create tenant: %w: %w", ErrInvalidTenant, err)
	}
	id, err := db.NewID()
	if err != nil {
		return TenantRecord{}, err
	}
	tenant, err := sqlcgen.New(migrator).CreateTenant(ctx, sqlcgen.CreateTenantParams{ID: id, Name: name, Slug: slug, Status: tenantActive})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
			err = ErrSlugTaken
		}
		return TenantRecord{}, fmt.Errorf("create tenant: %w", err)
	}
	return TenantRecord{ID: tenant.ID, Slug: tenant.Slug, Name: tenant.Name, Status: tenant.Status}, nil
}

// CreateFirstKey creates a key with any scope and no creator. It runs on a bronze_migrator pool.
// With ErrOutcomeUnknown, the result carries only the ID and name of the key that may exist.
func CreateFirstKey(ctx context.Context, migrator *pgxpool.Pool, tenantSlug string, env db.Environment, input CreateKeyInput) (CreateKeyResult, error) {
	q := sqlcgen.New(migrator)
	tenant, err := q.GetTenantBySlug(ctx, tenantSlug)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrTenantNotFound
	}
	if err != nil {
		return CreateKeyResult{}, fmt.Errorf("create api key: %w", err)
	}
	if tenant.Status != tenantActive {
		return CreateKeyResult{}, fmt.Errorf("create api key: %w", ErrTenantSuspended)
	}
	params, plaintext, err := newKey(db.TenantContext{TenantID: tenant.ID, Environment: env}, input)
	if err != nil {
		return CreateKeyResult{}, fmt.Errorf("create api key: %w", err)
	}

	row, err := q.CreateAPIKey(ctx, params)
	var pgErr *pgconn.PgError
	// Only an ERROR from PostgreSQL itself proves the insert was refused. FATAL, PANIC and pooler errors do not.
	if errors.As(err, &pgErr) && pgErr.SeverityUnlocalized == "ERROR" {
		return CreateKeyResult{}, fmt.Errorf("create api key: %w", err)
	}
	if err != nil {
		return CreateKeyResult{Key: KeyRecord{ID: params.ID, Name: params.Name}}, fmt.Errorf("create api key: %w: %w", ErrOutcomeUnknown, err)
	}
	return CreateKeyResult{Key: mapKey(sqlcgen.GetAPIKeyByIDRow(row)), APIKey: plaintext}, nil
}
