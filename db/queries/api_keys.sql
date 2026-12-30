-- name: CreateAPIKey :one
INSERT INTO public.api_keys (
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  key_salt,
  key_hash,
  scopes,
  expires_at,
  created_by_key_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  scopes,
  expires_at,
  revoked_at,
  last_used_at,
  created_at,
  updated_at,
  created_by_key_id;

-- name: GetAPIKeyByID :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  scopes,
  expires_at,
  revoked_at,
  last_used_at,
  created_at,
  updated_at,
  created_by_key_id
FROM public.api_keys
WHERE id = $1;

-- name: ListAPIKeys :many
SELECT
  id,
  tenant_id,
  environment,
  name,
  key_prefix,
  scopes,
  expires_at,
  revoked_at,
  last_used_at,
  created_at,
  updated_at,
  created_by_key_id
FROM public.api_keys
WHERE tenant_id = sqlc.arg(tenant_id)
  AND environment = sqlc.arg(environment)
  AND (
    sqlc.narg(cursor_time)::timestamptz IS NULL
    OR (created_at, id) < (sqlc.narg(cursor_time)::timestamptz, sqlc.narg(cursor_id)::uuid)
  )
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- Holds off a concurrent revoke until the grant commits.
-- name: LockAPIKeyForGrant :one
SELECT scopes, expires_at
FROM public.api_keys
WHERE id = $1
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
FOR SHARE;

-- name: RevokeAPIKey :one
UPDATE public.api_keys
SET revoked_at = now(), updated_at = now()
WHERE id = $1 AND revoked_at IS NULL
RETURNING id, revoked_at, updated_at;
