package access_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/living-metal/bronze/db/migrations"
	"github.com/living-metal/bronze/internal/access"
	"github.com/living-metal/bronze/internal/api"
	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
	"github.com/living-metal/bronze/internal/ledger"
)

type accessTestEnv struct {
	migrator *pgxpool.Pool
	app      *pgxpool.Pool
	keys     *access.PostgresKeyService
	auth     *api.PostgresKeyAuthenticator
}

func setupAccessIntegrationEnv(t *testing.T) accessTestEnv {
	t.Helper()

	migratorURL := os.Getenv("BRONZE_TEST_MIGRATOR_DATABASE_URL")
	appURL := os.Getenv("BRONZE_TEST_APP_DATABASE_URL")
	if migratorURL == "" || appURL == "" {
		if os.Getenv("BRONZE_REQUIRE_DB_TESTS") == "1" {
			t.Fatal("BRONZE_REQUIRE_DB_TESTS=1 but BRONZE_TEST_MIGRATOR_DATABASE_URL or BRONZE_TEST_APP_DATABASE_URL is unset")
		}
		t.Skip("skipping postgres access integration tests: set BRONZE_TEST_MIGRATOR_DATABASE_URL and BRONZE_TEST_APP_DATABASE_URL")
	}

	ctx := t.Context()
	migratorPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(migratorURL), MaxConns: 4, MinConns: 1})
	if err != nil {
		t.Fatalf("connect migrator pool: %v", err)
	}
	t.Cleanup(migratorPool.Close)
	if roleErr := db.VerifyMigratorRole(ctx, migratorPool); roleErr != nil {
		t.Fatalf("VerifyMigratorRole() error = %v", roleErr)
	}
	appPool, err := db.NewPool(ctx, db.PoolConfig{DatabaseURL: config.Secret(appURL), MaxConns: 4, MinConns: 1})
	if err != nil {
		t.Fatalf("connect bronze_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)
	if roleErr := db.VerifyAppRole(ctx, appPool); roleErr != nil {
		t.Fatalf("VerifyAppRole() error = %v", roleErr)
	}
	if dbErr := db.VerifyDisposableTestDB(ctx, migratorPool, appPool); dbErr != nil {
		t.Fatalf("VerifyDisposableTestDB() error = %v", dbErr)
	}
	if migrateErr := db.MigrateUp(ctx, migratorPool, db.MigrateOptions{
		MigrationsFS: migrations.FS,
		RiverSchema:  db.DefaultRiverSchema,
	}); migrateErr != nil {
		t.Fatalf("MigrateUp() error = %v", migrateErr)
	}

	keys, err := access.NewPostgresKeyService(appPool)
	if err != nil {
		t.Fatalf("NewPostgresKeyService() error = %v", err)
	}
	auth, err := api.NewPostgresKeyAuthenticator(appPool)
	if err != nil {
		t.Fatalf("NewPostgresKeyAuthenticator() error = %v", err)
	}
	return accessTestEnv{migrator: migratorPool, app: appPool, keys: keys, auth: auth}
}

func uniqueSlug() string {
	return "acc-" + uuid.Must(uuid.NewV7()).String()[24:]
}

func (env accessTestEnv) createTenant(ctx context.Context, t *testing.T) access.TenantRecord {
	t.Helper()
	tenant, err := access.CreateTenant(ctx, env.migrator, uniqueSlug(), "Access tenant")
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	return tenant
}

// firstKey creates a key as the host command does and returns what the API sees when that key calls it.
func (env accessTestEnv) firstKey(ctx context.Context, t *testing.T, slug string, environment db.Environment, expiresIn time.Duration, scopes ...string) db.AuthenticatedAPIKey {
	t.Helper()
	created, err := access.CreateFirstKey(ctx, env.migrator, slug, environment, access.CreateKeyInput{Name: "creator", Scopes: scopes, ExpiresIn: expiresIn})
	if err != nil {
		t.Fatalf("CreateFirstKey() error = %v", err)
	}
	authed, err := env.auth.Authenticate(ctx, created.APIKey)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	return authed
}

func (env accessTestEnv) listIDs(ctx context.Context, t *testing.T, tc db.TenantContext) []uuid.UUID {
	t.Helper()
	page, err := env.keys.ListKeys(ctx, tc, nil, ledger.MaxPageLimit)
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	ids := make([]uuid.UUID, len(page.Data))
	for i := range page.Data {
		ids[i] = page.Data[i].ID
	}
	return ids
}

func TestAccessIntegration_KeyGrantRules(t *testing.T) {
	env := setupAccessIntegrationEnv(t)
	ctx := t.Context()

	const pastedKey = "brz_test_17_synthetic-created-key"
	admin, both := []string{db.ScopeAdmin}, []string{db.ScopeAdmin, db.ScopePayload}
	for _, tt := range []struct {
		name             string
		creator          []string
		creatorExpiresIn time.Duration
		keyName          string // "" uses "new key"
		scopes           []string
		expiresIn        time.Duration
		wantErr          error
		wantText         string
	}{
		{name: "admin grants read and replay", creator: admin, scopes: []string{"read", "replay"}},
		{name: "admin grants admin", creator: admin, scopes: admin},
		{name: "admin grants payload", creator: admin, scopes: []string{"payload"}, wantErr: access.ErrScopeNotHeld, wantText: `"payload"`},
		{name: "admin grants read and payload", creator: admin, scopes: []string{"read", "payload"}, wantErr: access.ErrScopeNotHeld, wantText: `"payload"`},
		{name: "payload holder grants payload", creator: both, scopes: []string{"payload"}},
		{name: "read grants replay", creator: []string{"read"}, scopes: []string{"replay"}, wantErr: access.ErrScopeNotHeld, wantText: `"replay"`},

		{name: "expiring creator, no expiry", creator: admin, creatorExpiresIn: time.Hour, scopes: admin, wantErr: access.ErrInvalidKey},
		{name: "expiring creator, later expiry", creator: admin, creatorExpiresIn: time.Hour, scopes: admin, expiresIn: 2 * time.Hour, wantErr: access.ErrInvalidKey},
		{name: "expiring creator, earlier expiry", creator: admin, creatorExpiresIn: time.Hour, scopes: admin, expiresIn: 30 * time.Minute},
		{name: "lasting creator, with expiry", creator: admin, scopes: admin, expiresIn: 24 * time.Hour},

		{name: "no scopes", creator: both, wantErr: access.ErrInvalidKey, wantText: "scopes"},
		{name: "unknown scope", creator: both, scopes: []string{"read", "root"}, wantErr: access.ErrInvalidKey, wantText: "scopes"},
		{name: "key pasted as scope", creator: both, scopes: []string{pastedKey}, wantErr: access.ErrInvalidKey, wantText: "scopes"},
		{name: "blank name", creator: both, keyName: "  ", scopes: admin, wantErr: access.ErrInvalidKey, wantText: "name"},
		{name: "control character in name", creator: both, keyName: "a\x1bb", scopes: admin, wantErr: access.ErrInvalidKey, wantText: "name"},
		{name: "negative expiry", creator: both, scopes: admin, expiresIn: -time.Hour, wantErr: access.ErrInvalidKey, wantText: "expiry"},
		{name: "expiry under a minute", creator: both, scopes: admin, expiresIn: 59 * time.Second, wantErr: access.ErrInvalidKey, wantText: "expiry"},
		{name: "expiry over ten years", creator: both, scopes: admin, expiresIn: 315360001 * time.Second, wantErr: access.ErrInvalidKey, wantText: "expiry"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tenant := env.createTenant(ctx, t)
			creator := env.firstKey(ctx, t, tenant.Slug, db.EnvSandbox, tt.creatorExpiresIn, tt.creator...)
			input := access.CreateKeyInput{Name: "new key", Scopes: tt.scopes, ExpiresIn: tt.expiresIn}
			if tt.keyName != "" {
				input.Name = tt.keyName
			}

			before := time.Now()
			created, err := env.keys.CreateKey(ctx, creator, input)
			after := time.Now()

			if tt.wantErr != nil {
				want := tt.wantText
				if tt.creatorExpiresIn != 0 {
					want = creator.ExpiresAt.UTC().Format(time.RFC3339)
				}
				if !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), pastedKey) {
					t.Errorf("CreateKey() error = %v, want %v containing %q", err, tt.wantErr, want)
				}
				if !reflect.DeepEqual(created, access.CreateKeyResult{}) {
					t.Error("a refused CreateKey() returned a key")
				}
				if ids := env.listIDs(ctx, t, creator.TenantContext()); !slices.Equal(ids, []uuid.UUID{creator.APIKeyID}) {
					t.Errorf("keys after a refusal = %v, want only the creator", ids)
				}
				return
			}

			if err != nil {
				t.Fatalf("CreateKey() error = %v", err)
			}
			k := created.Key
			if k.TenantID != tenant.ID || k.Environment != "sandbox" || k.Name != "new key" || !slices.Equal(k.Scopes, tt.scopes) ||
				k.CreatedByKeyID == nil || *k.CreatedByKeyID != creator.APIKeyID || k.RevokedAt != nil || k.CreatedAt.IsZero() ||
				!strings.HasPrefix(created.APIKey, k.KeyPrefix+"_") {
				t.Errorf("CreateKey() = %+v", k)
			}
			if tt.expiresIn == 0 {
				if k.ExpiresAt != nil {
					t.Errorf("expires_at = %v, want none", k.ExpiresAt)
				}
			} else if k.ExpiresAt == nil || k.ExpiresAt.Before(before.Add(tt.expiresIn).Truncate(time.Microsecond)) || k.ExpiresAt.After(after.Add(tt.expiresIn)) {
				t.Errorf("expires_at = %v, want %s from now", k.ExpiresAt, tt.expiresIn)
			}
		})
	}

	// Grants follow the stored key. The caller's copy was read before the transaction and may be out of date.
	t.Run("stored key decides", func(t *testing.T) {
		tenant := env.createTenant(ctx, t)
		stale := env.firstKey(ctx, t, tenant.Slug, db.EnvSandbox, time.Hour, db.ScopeAdmin)
		expiresAt := stale.ExpiresAt.UTC().Format(time.RFC3339)
		stale.Scopes, stale.ExpiresAt = both, nil
		if _, err := env.keys.CreateKey(ctx, stale, access.CreateKeyInput{Name: "k", Scopes: []string{"payload"}, ExpiresIn: time.Minute}); !errors.Is(err, access.ErrScopeNotHeld) {
			t.Errorf("CreateKey() with a stale scope error = %v, want ErrScopeNotHeld", err)
		}
		if _, err := env.keys.CreateKey(ctx, stale, access.CreateKeyInput{Name: "k", Scopes: admin}); !errors.Is(err, access.ErrInvalidKey) || !strings.Contains(err.Error(), expiresAt) {
			t.Errorf("CreateKey() with a stale expiry error = %v, want ErrInvalidKey naming %s", err, expiresAt)
		}
	})

	t.Run("creator that cannot be used", func(t *testing.T) {
		tenant, other := env.createTenant(ctx, t), env.createTenant(ctx, t)
		_, prefix, salt, hash, err := crypto.GenerateAPIKey("sandbox")
		if err != nil {
			t.Fatalf("GenerateAPIKey() error = %v", err)
		}
		past := time.Now().Add(-time.Minute)
		expired, err := sqlcgen.New(env.migrator).CreateAPIKey(ctx, sqlcgen.CreateAPIKeyParams{
			ID: uuid.Must(uuid.NewV7()), TenantID: tenant.ID, Environment: "sandbox", Name: "expired",
			KeyPrefix: prefix, KeySalt: salt, KeyHash: hash, Scopes: admin, ExpiresAt: &past,
		})
		if err != nil {
			t.Fatalf("insert expired key error = %v", err)
		}
		foreign := env.firstKey(ctx, t, other.Slug, db.EnvSandbox, 0, db.ScopeAdmin)
		for name, id := range map[string]uuid.UUID{"expired": expired.ID, "another tenant's": foreign.APIKeyID, "unknown": uuid.Must(uuid.NewV7())} {
			creator := db.AuthenticatedAPIKey{APIKeyID: id, TenantID: tenant.ID, Environment: db.EnvSandbox, Scopes: admin}
			if _, err := env.keys.CreateKey(ctx, creator, access.CreateKeyInput{Name: "k", Scopes: admin}); !errors.Is(err, access.ErrCreatorInactive) {
				t.Errorf("CreateKey() with an %s creator error = %v, want ErrCreatorInactive", name, err)
			}
		}
	})
}

func TestAccessIntegration_KeyLifecycle(t *testing.T) {
	env := setupAccessIntegrationEnv(t)
	ctx := t.Context()
	tenant, other := env.createTenant(ctx, t), env.createTenant(ctx, t)
	creator := env.firstKey(ctx, t, tenant.Slug, db.EnvSandbox, 0, db.ScopeAdmin)
	tc := creator.TenantContext()

	scopes := []string{"replay", "read", "replay"}
	first, err := env.keys.CreateKey(ctx, creator, access.CreateKeyInput{Name: "  on-call  ", Scopes: scopes})
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}
	if !slices.Equal(first.Key.Scopes, []string{"read", "replay"}) || first.Key.Name != "on-call" {
		t.Errorf("CreateKey() = %+v, want name on-call and scopes [read replay]", first.Key)
	}
	if !slices.Equal(scopes, []string{"replay", "read", "replay"}) {
		t.Errorf("CreateKey() changed the caller's scopes to %v", scopes)
	}
	authed, err := env.auth.Authenticate(ctx, first.APIKey)
	if err != nil || authed.APIKeyID != first.Key.ID || authed.TenantContext() != tc || !slices.Equal(authed.Scopes, []string{"read", "replay"}) {
		t.Fatalf("Authenticate() = %+v, error = %v, want the created key", authed, err)
	}

	second, err := env.keys.CreateKey(ctx, creator, access.CreateKeyInput{Name: "second", Scopes: []string{"read"}})
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	t.Run("paging", func(t *testing.T) {
		page, err := env.keys.ListKeys(ctx, tc, nil, 2)
		if err != nil || !page.HasMore || len(page.Data) != 2 || !reflect.DeepEqual(page.Data[0], second.Key) || !reflect.DeepEqual(page.Data[1], first.Key) {
			t.Fatalf("first page = %+v, error = %v, want the second key, the first key and more", page, err)
		}
		cursor, err := ledger.DecodeCursor(page.NextCursor)
		if err != nil {
			t.Fatalf("DecodeCursor() error = %v", err)
		}
		page, err = env.keys.ListKeys(ctx, tc, &cursor, 2)
		if err != nil || page.HasMore || page.NextCursor != "" || len(page.Data) != 1 || page.Data[0].ID != creator.APIKeyID || page.Data[0].CreatedByKeyID != nil {
			t.Fatalf("last page = %+v, error = %v, want only the creator", page, err)
		}
		if _, err := env.keys.ListKeys(ctx, tc, &ledger.Cursor{}, 2); !errors.Is(err, ledger.ErrInvalidCursor) {
			t.Errorf("ListKeys() with an empty cursor error = %v, want ErrInvalidCursor", err)
		}
	})

	t.Run("other tenant and environment", func(t *testing.T) {
		for name, scope := range map[string]db.TenantContext{
			"tenant":      {TenantID: other.ID, Environment: db.EnvSandbox},
			"environment": {TenantID: tenant.ID, Environment: db.EnvLive},
		} {
			if _, err := env.keys.RevokeKey(ctx, scope, first.Key.ID); !errors.Is(err, access.ErrKeyNotFound) {
				t.Errorf("RevokeKey() from another %s error = %v, want ErrKeyNotFound", name, err)
			}
			if page, err := env.keys.ListKeys(ctx, scope, nil, 0); err != nil || page.Data == nil || len(page.Data) != 0 {
				t.Errorf("ListKeys() from another %s = %+v, error = %v, want an empty non-nil page", name, page, err)
			}
		}
		if _, err := env.auth.Authenticate(ctx, first.APIKey); err != nil {
			t.Errorf("Authenticate() after refused revokes error = %v", err)
		}
	})

	t.Run("revoke", func(t *testing.T) {
		revoked, err := env.keys.RevokeKey(ctx, tc, first.Key.ID)
		if err != nil || revoked.RevokedAt == nil {
			t.Fatalf("RevokeKey() = %+v, error = %v, want a revoked key", revoked, err)
		}
		want := first.Key
		want.RevokedAt = revoked.RevokedAt
		if !reflect.DeepEqual(revoked, want) {
			t.Errorf("RevokeKey() = %+v, want %+v", revoked, want)
		}
		if _, err := env.auth.Authenticate(ctx, first.APIKey); !errors.Is(err, api.ErrUnauthorized) {
			t.Errorf("Authenticate() after RevokeKey() error = %v, want ErrUnauthorized", err)
		}
		if again, err := env.keys.RevokeKey(ctx, tc, first.Key.ID); err != nil || !reflect.DeepEqual(again, revoked) {
			t.Errorf("second RevokeKey() = %+v, error = %v, want %+v", again, err, revoked)
		}
		if _, err := env.auth.Authenticate(ctx, second.APIKey); err != nil {
			t.Errorf("Authenticate() with the other key error = %v", err)
		}
		if _, err := env.keys.RevokeKey(ctx, tc, uuid.Must(uuid.NewV7())); !errors.Is(err, access.ErrKeyNotFound) {
			t.Errorf("RevokeKey() of an unknown key error = %v, want ErrKeyNotFound", err)
		}
		if self, err := env.keys.RevokeKey(ctx, tc, creator.APIKeyID); err != nil || self.RevokedAt == nil {
			t.Errorf("RevokeKey() of the caller's own key = %+v, error = %v", self, err)
		}
	})
}

// commitOnceBlocking holds a tenant transaction open until another session waits for it, then commits.
func (env accessTestEnv) commitOnceBlocking(ctx context.Context, t *testing.T, tc db.TenantContext, lock func(ctx context.Context, q *sqlcgen.Queries) error, start func()) {
	t.Helper()
	if err := db.WithTenantTx(ctx, env.app, tc, func(txCtx context.Context, tx pgx.Tx) error {
		if err := lock(txCtx, sqlcgen.New(tx)); err != nil {
			return err
		}
		go start()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var waiting bool
			if err := tx.QueryRow(txCtx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
				return err
			}
			if waiting {
				return nil
			}
			if time.Now().After(deadline) {
				return errors.New("no session ever waited for the key's lock")
			}
		}
	}); err != nil {
		t.Fatalf("tenant tx error = %v", err)
	}
}

func TestAccessIntegration_RevokeStopsMinting(t *testing.T) {
	env := setupAccessIntegrationEnv(t)
	ctx := t.Context()
	input := access.CreateKeyInput{Name: "minted", Scopes: []string{db.ScopeRead}}

	assertNoNewKey := func(t *testing.T, creator db.AuthenticatedAPIKey) {
		t.Helper()
		if ids := env.listIDs(ctx, t, creator.TenantContext()); !slices.Equal(ids, []uuid.UUID{creator.APIKeyID}) {
			t.Errorf("keys = %v, want only the creator", ids)
		}
	}

	t.Run("revoke waits for a grant", func(t *testing.T) {
		creator := env.firstKey(ctx, t, env.createTenant(ctx, t).Slug, db.EnvSandbox, 0, db.ScopeAdmin)
		revoked := make(chan error, 1)
		env.commitOnceBlocking(ctx, t, creator.TenantContext(), func(ctx context.Context, q *sqlcgen.Queries) error {
			_, err := q.LockAPIKeyForGrant(ctx, creator.APIKeyID)
			return err
		}, func() {
			_, err := env.keys.RevokeKey(ctx, creator.TenantContext(), creator.APIKeyID)
			revoked <- err
		})
		if err := <-revoked; err != nil {
			t.Fatalf("RevokeKey() error = %v", err)
		}
		if _, err := env.keys.CreateKey(ctx, creator, input); !errors.Is(err, access.ErrCreatorInactive) {
			t.Errorf("CreateKey() after RevokeKey() returned error = %v, want ErrCreatorInactive", err)
		}
		assertNoNewKey(t, creator)
	})

	t.Run("grant waits for a revoke", func(t *testing.T) {
		creator := env.firstKey(ctx, t, env.createTenant(ctx, t).Slug, db.EnvSandbox, 0, db.ScopeAdmin)
		created := make(chan error, 1)
		env.commitOnceBlocking(ctx, t, creator.TenantContext(), func(ctx context.Context, q *sqlcgen.Queries) error {
			_, err := q.RevokeAPIKey(ctx, creator.APIKeyID)
			return err
		}, func() {
			_, err := env.keys.CreateKey(ctx, creator, input)
			created <- err
		})
		if err := <-created; !errors.Is(err, access.ErrCreatorInactive) {
			t.Errorf("CreateKey() error = %v, want ErrCreatorInactive", err)
		}
		assertNoNewKey(t, creator)
	})
}

// lostAnswer lets an insert commit, then replaces PostgreSQL's answer. An empty replacement drops the connection.
type lostAnswer struct {
	net.Conn
	instead []byte
}

func (c lostAnswer) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil && bytes.Contains(b[:n], []byte("INSERT 0 1")) {
		if n = copy(b, c.instead); n == 0 {
			err = io.ErrUnexpectedEOF
		}
	}
	return n, err
}

func TestAccessIntegration_TenantsAndFirstKeys(t *testing.T) {
	env := setupAccessIntegrationEnv(t)
	ctx := t.Context()

	slug := uniqueSlug()
	tenant, err := access.CreateTenant(ctx, env.migrator, slug, "  Acme  ")
	if err != nil || tenant.ID == uuid.Nil || tenant.Slug != slug || tenant.Name != "Acme" || tenant.Status != "active" {
		t.Fatalf("CreateTenant() = %+v, error = %v", tenant, err)
	}
	if _, err = access.CreateTenant(ctx, env.migrator, slug, "Again"); !errors.Is(err, access.ErrSlugTaken) {
		t.Errorf("CreateTenant() with the same slug error = %v, want ErrSlugTaken", err)
	}
	for _, bad := range []string{"Ac", "-acme", "a", strings.Repeat("a", 65)} {
		if _, err = access.CreateTenant(ctx, env.migrator, bad, "Acme"); !errors.Is(err, access.ErrInvalidTenant) {
			t.Errorf("CreateTenant(%q) error = %v, want ErrInvalidTenant", bad, err)
		}
	}
	if _, err = access.CreateTenant(ctx, env.migrator, uniqueSlug(), " "); !errors.Is(err, access.ErrInvalidTenant) {
		t.Errorf("CreateTenant() with a blank name error = %v, want ErrInvalidTenant", err)
	}

	input := access.CreateKeyInput{Name: "ops", Scopes: []string{"payload", "admin"}, ExpiresIn: time.Hour}
	created, err := access.CreateFirstKey(ctx, env.migrator, slug, db.EnvLive, input)
	if err != nil {
		t.Fatalf("CreateFirstKey() error = %v", err)
	}
	k := created.Key
	if k.TenantID != tenant.ID || k.Environment != "live" || k.Name != "ops" || k.CreatedByKeyID != nil || k.ExpiresAt == nil || !slices.Equal(k.Scopes, []string{"admin", "payload"}) {
		t.Errorf("CreateFirstKey() = %+v", k)
	}
	if authed, authErr := env.auth.Authenticate(ctx, created.APIKey); authErr != nil || authed.APIKeyID != k.ID || !authed.HasScope(db.ScopePayload) {
		t.Errorf("Authenticate() = %+v, error = %v, want the first key", authed, authErr)
	}

	if _, err = access.CreateFirstKey(ctx, env.migrator, slug, db.EnvLive, access.CreateKeyInput{Name: "ops", Scopes: []string{"root"}}); !errors.Is(err, access.ErrInvalidKey) {
		t.Errorf("CreateFirstKey() with an unknown scope error = %v, want ErrInvalidKey", err)
	}
	if _, err = access.CreateFirstKey(ctx, env.migrator, uniqueSlug(), db.EnvLive, input); !errors.Is(err, access.ErrTenantNotFound) {
		t.Errorf("CreateFirstKey() for an unknown tenant error = %v, want ErrTenantNotFound", err)
	}

	// Without PostgreSQL's own refusal, the key may exist. Here it always does.
	stored := []uuid.UUID{k.ID}
	for name, answer := range map[string]*pgproto3.ErrorResponse{
		"dropped connection": nil,
		"pooler error":       {Severity: "FATAL", Code: "08P01"},
		"server shutdown":    {Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: "57P01"},
	} {
		var instead []byte
		if answer != nil {
			if instead, err = answer.Encode(nil); err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
		}
		lossyConfig := env.migrator.Config()
		dial := lossyConfig.ConnConfig.DialFunc
		lossyConfig.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, dialErr := dial(ctx, network, addr)
			return lostAnswer{conn, instead}, dialErr
		}
		lossy, poolErr := pgxpool.NewWithConfig(ctx, lossyConfig)
		if poolErr != nil {
			t.Fatalf("connect lossy pool: %v", poolErr)
		}
		t.Cleanup(lossy.Close)
		lost, lostErr := access.CreateFirstKey(ctx, lossy, slug, db.EnvLive, input)
		if !errors.Is(lostErr, access.ErrOutcomeUnknown) || lost.Key.Name != "ops" || lost.APIKey != "" {
			t.Errorf("CreateFirstKey() after a %s = %+v, error = %v, want ErrOutcomeUnknown with the key's ID and name", name, lost.Key, lostErr)
		}
		stored = slices.Insert(stored, 0, lost.Key.ID)
	}

	readOnlyConfig := env.migrator.Config()
	readOnlyConfig.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	readOnly, err := pgxpool.NewWithConfig(ctx, readOnlyConfig)
	if err != nil {
		t.Fatalf("connect read-only pool: %v", err)
	}
	t.Cleanup(readOnly.Close)
	if refused, err := access.CreateFirstKey(ctx, readOnly, slug, db.EnvLive, input); err == nil || errors.Is(err, access.ErrOutcomeUnknown) || refused.Key.ID != uuid.Nil {
		t.Errorf("CreateFirstKey() refused by PostgreSQL = %+v, error = %v, want a certain failure", refused.Key, err)
	}

	if _, err := env.migrator.Exec(ctx, `UPDATE public.tenants SET status = 'suspended' WHERE id = $1`, tenant.ID); err != nil {
		t.Fatalf("suspend tenant: %v", err)
	}
	if _, err := access.CreateFirstKey(ctx, env.migrator, slug, db.EnvLive, input); !errors.Is(err, access.ErrTenantSuspended) {
		t.Errorf("CreateFirstKey() for a suspended tenant error = %v, want ErrTenantSuspended", err)
	}
	if ids := env.listIDs(ctx, t, db.TenantContext{TenantID: tenant.ID, Environment: db.EnvLive}); !slices.Equal(ids, stored) {
		t.Errorf("keys = %v, want %v", ids, stored)
	}
}
