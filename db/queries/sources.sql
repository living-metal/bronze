-- name: CreateSource :one
INSERT INTO public.sources (
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  replay_window_seconds,
  config
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
RETURNING
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at;

-- name: GetSourceByID :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at
FROM public.sources
WHERE id = $1;

-- name: GetSourceByIDForUpdate :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at
FROM public.sources
WHERE id = $1
-- NO KEY: still holds off intake and other source changes, without blocking foreign key checks from workers.
FOR NO KEY UPDATE;

-- name: ListSources :many
SELECT
  id,
  tenant_id,
  environment,
  name,
  provider,
  status,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  replay_window_seconds,
  config,
  created_at,
  updated_at
FROM public.sources
WHERE tenant_id = sqlc.arg(tenant_id)
  AND environment = sqlc.arg(environment)
  AND (sqlc.narg(name)::text IS NULL OR name = sqlc.narg(name)::text)
  AND (sqlc.narg(status)::text IS NULL OR status = sqlc.narg(status)::text)
  AND (
    sqlc.narg(cursor_time)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_time)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- Serializes creates and renames, so a SourceNameTaken answer holds until the transaction ends.
-- name: LockSourceNames :exec
SELECT pg_advisory_xact_lock(hashtextextended('bronze.source_names:' || sqlc.arg(tenant_id)::text || ':' || sqlc.arg(environment)::text, 0));

-- name: SourceNameTaken :one
SELECT EXISTS (
  SELECT 1
  FROM public.sources
  WHERE tenant_id = sqlc.arg(tenant_id)
    AND environment = sqlc.arg(environment)
    AND name = sqlc.arg(name)
    AND id <> sqlc.arg(except_id)
);

-- Every change to a source must advance updated_at, because intake compares it. now() is when the transaction began,
-- which can be before a change that committed while this one waited for a lock.
-- name: UpdateSourceSettings :one
UPDATE public.sources
SET
  name = $2,
  config = $3,
  replay_window_seconds = $4,
  updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
WHERE id = $1
RETURNING id, updated_at;

-- name: UpdateSourceStatus :one
UPDATE public.sources
SET
  status = $2,
  updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
WHERE id = $1
RETURNING id, status, updated_at;

-- name: RotateSourceSecrets :one
UPDATE public.sources
SET
  secondary_secret_ciphertext = signing_secret_ciphertext,
  secondary_key_version = key_version,
  signing_secret_ciphertext = $2,
  key_version = $3,
  secret_rotated_at = now(),
  updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
WHERE id = $1
RETURNING
  id,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  updated_at;

-- name: ClearSecondarySourceSecret :one
UPDATE public.sources
SET
  secondary_secret_ciphertext = NULL,
  secondary_key_version = NULL,
  updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
WHERE id = $1
RETURNING
  id,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  updated_at;

-- name: LockTenantForIngest :one
SELECT COALESCE(public.lock_tenant_for_ingest(), '')::text AS tenant_status;

-- name: CheckSourceForIngest :one
SELECT
  s.status,
  s.key_version,
  s.secondary_key_version,
  s.replay_window_seconds,
  s.updated_at
FROM public.sources s
WHERE s.id = $1
FOR SHARE OF s;
