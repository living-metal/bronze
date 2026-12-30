-- name: InsertRoute :one
INSERT INTO public.routes (
  id,
  tenant_id,
  environment,
  name,
  status,
  destination_url,
  payload_mode,
  filter,
  signing_secret_ciphertext,
  key_version,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  current_revision
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
RETURNING id, created_at, updated_at;

-- name: GetRouteByID :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  status,
  destination_url,
  payload_mode,
  filter,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  current_revision,
  created_at,
  updated_at
FROM public.routes
WHERE id = $1
LIMIT 1;

-- name: GetRouteByIDForUpdate :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  status,
  destination_url,
  payload_mode,
  filter,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  current_revision,
  created_at,
  updated_at
FROM public.routes
WHERE id = $1
-- NO KEY: still serializes route updates, without blocking foreign key checks from delivery workers.
FOR NO KEY UPDATE;

-- Holds off route updates, but not other delivery workers on the same route.
-- name: GetRouteByIDForShare :one
SELECT
  id,
  tenant_id,
  environment,
  name,
  status,
  destination_url,
  payload_mode,
  filter,
  signing_secret_ciphertext,
  key_version,
  secondary_secret_ciphertext,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  current_revision,
  created_at,
  updated_at
FROM public.routes
WHERE id = $1
FOR SHARE;

-- Takes no lock. Before planning a delivery as paused, read the route again with GetRouteByIDForShare:
-- a resume that committed in between would leave the delivery paused with no job.
-- name: ListPlannableRoutes :many
SELECT
  id,
  tenant_id,
  environment,
  name,
  status,
  destination_url,
  payload_mode,
  filter,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  current_revision,
  created_at,
  updated_at
FROM public.routes
WHERE tenant_id = $1
  AND environment = $2
  AND status IN ('active', 'paused')
ORDER BY created_at ASC, id ASC;

-- name: UpdateRoute :one
UPDATE public.routes
SET
  name = $2,
  destination_url = $3,
  payload_mode = $4,
  filter = $5,
  max_attempts = $6,
  timeout_ms = $7,
  max_concurrency = $8,
  rate_limit_per_sec = $9,
  breaker_failure_threshold = $10,
  breaker_cooldown_seconds = $11,
  current_revision = $12,
  updated_at = now()
WHERE id = $1
RETURNING id, current_revision, updated_at;

-- name: UpdateRouteStatus :one
UPDATE public.routes
SET
  status = $2,
  updated_at = now()
WHERE id = $1
RETURNING id, status, updated_at;

-- name: RotateRouteSigningSecret :one
UPDATE public.routes
SET
  secondary_secret_ciphertext = signing_secret_ciphertext,
  secondary_key_version = key_version,
  signing_secret_ciphertext = $2,
  key_version = $3,
  secret_rotated_at = now(),
  updated_at = now()
WHERE id = $1
RETURNING
  id,
  key_version,
  secondary_key_version,
  secret_rotated_at,
  updated_at;

-- name: InsertRouteRevision :one
INSERT INTO public.route_revisions (
  id,
  tenant_id,
  environment,
  route_id,
  revision,
  destination_url,
  payload_mode,
  filter,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
RETURNING id, created_at;

-- name: GetRouteRevision :one
SELECT
  id,
  tenant_id,
  environment,
  route_id,
  revision,
  destination_url,
  payload_mode,
  filter,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  created_at
FROM public.route_revisions
WHERE tenant_id = $1
  AND environment = $2
  AND route_id = $3
  AND revision = $4;

-- name: ListRouteRevisions :many
SELECT
  id,
  tenant_id,
  environment,
  route_id,
  revision,
  destination_url,
  payload_mode,
  filter,
  max_attempts,
  timeout_ms,
  max_concurrency,
  rate_limit_per_sec,
  breaker_failure_threshold,
  breaker_cooldown_seconds,
  created_at
FROM public.route_revisions
WHERE tenant_id = $1
  AND environment = $2
  AND route_id = $3
ORDER BY revision DESC;

-- name: InsertDeliveryIfNotExists :one
INSERT INTO public.deliveries (
  id,
  tenant_id,
  environment,
  route_id,
  route_revision,
  canonical_event_id,
  raw_event_id,
  raw_event_created_at,
  idempotency_key,
  status,
  max_attempts,
  next_attempt_at,
  parent_delivery_id,
  replay_batch_id,
  replay_actor,
  replay_reason
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
-- No conflict target: originals and replays are deduplicated by two different partial unique indexes.
ON CONFLICT DO NOTHING
RETURNING id, created_at;

-- name: GetDeliveryByID :one
SELECT
  id,
  tenant_id,
  environment,
  route_id,
  route_revision,
  canonical_event_id,
  raw_event_id,
  raw_event_created_at,
  idempotency_key,
  status,
  attempt_count,
  max_attempts,
  circuit_deferral_count,
  has_uncertain_attempt,
  next_attempt_at,
  last_attempt_at,
  delivered_at,
  last_status_code,
  last_error,
  parent_delivery_id,
  replay_batch_id,
  replay_actor,
  replay_reason,
  created_at,
  updated_at
FROM public.deliveries
WHERE id = $1
LIMIT 1;

-- name: GetDeliveryForUpdate :one
SELECT
  id,
  tenant_id,
  environment,
  route_id,
  route_revision,
  canonical_event_id,
  raw_event_id,
  raw_event_created_at,
  idempotency_key,
  status,
  attempt_count,
  max_attempts,
  circuit_deferral_count,
  has_uncertain_attempt,
  next_attempt_at,
  last_attempt_at,
  delivered_at,
  last_status_code,
  last_error,
  parent_delivery_id,
  replay_batch_id,
  replay_actor,
  replay_reason,
  created_at,
  updated_at
FROM public.deliveries
WHERE id = $1
FOR UPDATE;

-- This and the other single-delivery transitions compare attempt_count and status before they write. No row means
-- another worker moved the delivery on, so the caller must not record its own result over it.
-- mark_uncertain only ever sets the flag: a later success does not settle an earlier unknown outcome.
-- name: ClaimDeliveryAttempt :one
UPDATE public.deliveries
SET
  attempt_count = attempt_count + 1,
  status = 'in_flight',
  next_attempt_at = NULL,
  last_attempt_at = sqlc.arg(last_attempt_at)::timestamptz,
  has_uncertain_attempt = has_uncertain_attempt OR sqlc.arg(mark_uncertain)::boolean,
  last_error = sqlc.arg(last_error),
  updated_at = now()
WHERE id = sqlc.arg(id)
  AND attempt_count = sqlc.arg(expected_attempt_count)
  AND status IN ('pending', 'snoozed', 'in_flight')
  AND attempt_count < max_attempts
RETURNING id, attempt_count, max_attempts, has_uncertain_attempt, updated_at;

-- name: CompleteDeliveryDelivered :one
UPDATE public.deliveries
SET
  status = 'delivered',
  next_attempt_at = NULL,
  delivered_at = sqlc.arg(delivered_at)::timestamptz,
  last_status_code = sqlc.arg(last_status_code)::integer,
  last_error = '',
  updated_at = now()
WHERE id = sqlc.arg(id)
  AND attempt_count = sqlc.arg(expected_attempt_count)
  AND status IN ('in_flight')
RETURNING id, attempt_count, updated_at;

-- name: SnoozeDelivery :one
UPDATE public.deliveries
SET
  status = 'snoozed',
  next_attempt_at = sqlc.arg(next_attempt_at)::timestamptz,
  has_uncertain_attempt = has_uncertain_attempt OR sqlc.arg(mark_uncertain)::boolean,
  last_status_code = sqlc.narg(last_status_code),
  last_error = sqlc.arg(last_error),
  updated_at = now()
WHERE id = sqlc.arg(id)
  AND attempt_count = sqlc.arg(expected_attempt_count)
  AND status IN ('pending', 'snoozed', 'in_flight')
RETURNING id, attempt_count, updated_at;

-- name: DeferDeliveryCircuitOpen :one
UPDATE public.deliveries
SET
  status = 'snoozed',
  circuit_deferral_count = circuit_deferral_count + 1,
  next_attempt_at = sqlc.arg(next_attempt_at)::timestamptz,
  last_error = sqlc.arg(last_error),
  updated_at = now()
WHERE id = sqlc.arg(id)
  AND attempt_count = sqlc.arg(expected_attempt_count)
  AND status IN ('pending', 'snoozed', 'in_flight')
RETURNING id, attempt_count, circuit_deferral_count, updated_at;

-- Lock the route with GetRouteByIDForShare and confirm it is still inactive before locking the
-- delivery. Otherwise a concurrent resume can miss this row and leave it paused forever.
-- name: PauseDelivery :one
UPDATE public.deliveries
SET
  status = 'paused',
  next_attempt_at = NULL,
  has_uncertain_attempt = has_uncertain_attempt OR sqlc.arg(mark_uncertain)::boolean,
  last_status_code = sqlc.narg(last_status_code),
  last_error = sqlc.arg(last_error),
  updated_at = now()
WHERE id = sqlc.arg(id)
  AND attempt_count = sqlc.arg(expected_attempt_count)
  AND status IN ('pending', 'snoozed', 'in_flight')
RETURNING id, attempt_count, updated_at;

-- An in_flight request cannot be recalled, so its worker records the result and then pauses it.
-- name: PauseRoutePendingDeliveries :many
UPDATE public.deliveries
SET
  status = 'paused',
  next_attempt_at = NULL,
  updated_at = now()
WHERE tenant_id = $1
  AND environment = $2
  AND route_id = $3
  AND status IN ('pending', 'snoozed')
RETURNING id;

-- Hold the GetRouteByIDForUpdate lock in every transaction that runs a batch. Workers lock deliveries under
-- the shared route lock, and SKIP LOCKED would leave such a row paused forever.
-- name: ResumeRoutePausedDeliveries :many
WITH batch AS (
  SELECT p.id
  FROM public.deliveries p
  WHERE p.tenant_id = $1
    AND p.environment = $2
    AND p.route_id = $3
    AND p.status = 'paused'
  ORDER BY p.created_at ASC, p.id ASC
  LIMIT sqlc.arg(batch_limit)::integer
  -- NO KEY: a foreign key check on the delivery must not make this skip it.
  FOR NO KEY UPDATE SKIP LOCKED
)
UPDATE public.deliveries d
SET
  status = 'pending',
  next_attempt_at = now(),
  updated_at = now()
FROM batch
WHERE d.id = batch.id
RETURNING d.id, d.canonical_event_id, d.route_id;

-- name: EscalateDeliveryToDLQ :one
UPDATE public.deliveries
SET
  status = 'dlq',
  next_attempt_at = NULL,
  has_uncertain_attempt = has_uncertain_attempt OR sqlc.arg(mark_uncertain)::boolean,
  last_status_code = sqlc.narg(last_status_code),
  last_error = sqlc.arg(last_error),
  updated_at = now()
WHERE id = sqlc.arg(id)
  AND attempt_count = sqlc.arg(expected_attempt_count)
  AND status IN ('pending', 'snoozed', 'in_flight')
RETURNING id, route_id, canonical_event_id, attempt_count, updated_at;

-- name: InsertDeliveryAttempt :one
INSERT INTO public.delivery_attempts (
  id,
  tenant_id,
  environment,
  delivery_id,
  route_id,
  route_revision,
  attempt_number,
  outcome,
  http_status,
  response_snippet,
  error_message,
  duration_ms,
  started_at,
  completed_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
RETURNING id, created_at;

-- name: ListDeliveryAttempts :many
SELECT
  id,
  tenant_id,
  environment,
  delivery_id,
  route_id,
  route_revision,
  attempt_number,
  outcome,
  http_status,
  response_snippet,
  error_message,
  duration_ms,
  started_at,
  completed_at,
  created_at
FROM public.delivery_attempts
WHERE tenant_id = $1
  AND environment = $2
  AND delivery_id = $3
ORDER BY attempt_number ASC;

-- name: InsertDLQEntryIfNotExists :one
INSERT INTO public.dlq_entries (
  id,
  tenant_id,
  environment,
  delivery_id,
  route_id,
  canonical_event_id,
  failure_reason,
  last_http_status,
  attempt_count
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (tenant_id, environment, delivery_id) DO NOTHING
RETURNING id, created_at;

-- name: GetDLQEntryByID :one
SELECT
  id,
  tenant_id,
  environment,
  delivery_id,
  route_id,
  canonical_event_id,
  status,
  failure_reason,
  last_http_status,
  attempt_count,
  replayed_count,
  last_replayed_at,
  last_replayed_by,
  last_replay_reason,
  created_at,
  updated_at
FROM public.dlq_entries
WHERE id = $1
LIMIT 1;

-- name: MarkDLQEntryReplayed :one
UPDATE public.dlq_entries
SET
  status = 'replayed',
  replayed_count = replayed_count + 1,
  last_replayed_at = now(),
  last_replayed_by = sqlc.arg(last_replayed_by),
  last_replay_reason = sqlc.arg(last_replay_reason),
  updated_at = now()
WHERE id = sqlc.arg(id)
RETURNING id, status, replayed_count, last_replayed_at, updated_at;

-- The no-op update locks an existing row, so one round trip both creates and locks the state.
-- name: UpsertAndLockRouteBreakerState :one
INSERT INTO public.route_breaker_state (tenant_id, environment, route_id)
VALUES ($1, $2, $3)
ON CONFLICT (tenant_id, environment, route_id)
DO UPDATE SET updated_at = public.route_breaker_state.updated_at
RETURNING
  tenant_id,
  environment,
  route_id,
  state,
  consecutive_failures,
  cooldown_until,
  window_started_at,
  window_count,
  updated_at;

-- name: GetRouteBreakerStateForUpdate :one
SELECT
  tenant_id,
  environment,
  route_id,
  state,
  consecutive_failures,
  cooldown_until,
  window_started_at,
  window_count,
  updated_at
FROM public.route_breaker_state
WHERE tenant_id = $1
  AND environment = $2
  AND route_id = $3
FOR UPDATE;

-- name: UpdateRouteBreakerState :one
UPDATE public.route_breaker_state
SET
  state = $4,
  consecutive_failures = $5,
  cooldown_until = $6,
  window_started_at = $7,
  window_count = $8,
  updated_at = now()
WHERE tenant_id = $1
  AND environment = $2
  AND route_id = $3
RETURNING updated_at;

-- Run this after locking the breaker state, never in the same statement: it needs a snapshot that
-- includes leases committed while it waited for the lock.
-- name: PruneAndCountRouteBreakerLeases :one
WITH pruned AS (
  DELETE FROM public.route_breaker_leases e
  WHERE e.tenant_id = $1
    AND e.environment = $2
    AND e.route_id = $3
    AND e.expires_at <= sqlc.arg(now)::timestamptz
  RETURNING e.lease_token
)
SELECT
  COUNT(*)::integer AS active_count,
  COALESCE(BOOL_OR(l.is_probe), false)::boolean AS has_active_probe
FROM public.route_breaker_leases l
WHERE l.tenant_id = $1
  AND l.environment = $2
  AND l.route_id = $3
  AND l.expires_at > sqlc.arg(now)::timestamptz
  AND l.lease_token NOT IN (SELECT pruned.lease_token FROM pruned);

-- name: CommitRouteBreakerAcquire :exec
WITH upd AS (
  UPDATE public.route_breaker_state
  SET
    state = $4,
    consecutive_failures = $5,
    cooldown_until = $6,
    window_started_at = $7,
    window_count = $8,
    updated_at = now()
  WHERE tenant_id = $1
    AND environment = $2
    AND route_id = $3
)
INSERT INTO public.route_breaker_leases (
  lease_token,
  tenant_id,
  environment,
  route_id,
  is_probe,
  expires_at
)
VALUES ($9, $1, $2, $3, $10, $11);

-- name: DeleteRouteBreakerLease :one
DELETE FROM public.route_breaker_leases
WHERE tenant_id = $1
  AND environment = $2
  AND route_id = $3
  AND lease_token = $4
RETURNING lease_token, is_probe;
