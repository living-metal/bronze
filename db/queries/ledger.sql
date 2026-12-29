-- name: InsertCanonicalEvent :one
INSERT INTO public.canonical_events (
  id,
  tenant_id,
  environment,
  source_id,
  raw_event_id,
  raw_event_created_at,
  provider,
  provider_event_type,
  external_event_id,
  event_type,
  external_object_id,
  occurred_at,
  data,
  metadata
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (tenant_id, raw_event_id) DO NOTHING
RETURNING id, created_at;

-- name: GetCanonicalEventByID :one
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  raw_event_id,
  raw_event_created_at,
  provider,
  provider_event_type,
  external_event_id,
  event_type,
  external_object_id,
  occurred_at,
  data,
  metadata,
  created_at
FROM public.canonical_events
WHERE id = $1
LIMIT 1;

-- name: InsertLedgerEntry :one
INSERT INTO public.ledger_entries (
  id,
  tenant_id,
  environment,
  source_id,
  canonical_event_id,
  external_object_id,
  entry_type,
  direction,
  amount_minor,
  currency,
  status,
  occurred_at,
  metadata,
  movement_key
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
ON CONFLICT (tenant_id, environment, source_id, movement_key) WHERE movement_key <> '' DO NOTHING
RETURNING id, created_at;

-- name: ComputeTransactionCumulativeTotals :one
SELECT
  GREATEST(COALESCE(SUM(
    CASE
      WHEN entry_type = 'refund' AND direction = 'debit' AND status IN ('settled', 'reversed') THEN amount_minor
      WHEN entry_type = 'refund' AND direction = 'credit' AND status IN ('settled', 'reversed') THEN -amount_minor
      WHEN entry_type = 'transfer' AND direction = 'credit' AND (
        status = 'reversed'
        OR COALESCE(metadata ? 'reversal_id', false)
        OR COALESCE(metadata ? 'reversed_total_minor', false)
      ) THEN amount_minor
      ELSE 0
    END
  ), 0), 0)::bigint AS refunded_amount_minor,
  GREATEST(COALESCE(SUM(
    CASE
      WHEN entry_type = 'dispute' AND direction = 'debit' AND status IN ('settled', 'reversed') THEN amount_minor
      WHEN entry_type = 'dispute' AND direction = 'credit' AND status IN ('settled', 'reversed') THEN -amount_minor
      ELSE 0
    END
  ), 0), 0)::bigint AS disputed_amount_minor,
  COALESCE(SUM(
    CASE
      WHEN entry_type = 'settlement' AND direction = 'debit' AND status IN ('settled', 'reversed') THEN amount_minor
      ELSE 0
    END
  ), 0)::bigint AS returned_amount_minor,
  COALESCE(BOOL_OR(entry_type = 'dispute' AND (
    metadata->>'dispute_outcome' = 'lost'
    OR (status = 'reversed' AND direction = 'debit')
  )), false)::boolean AS has_lost_dispute,
  COALESCE(BOOL_OR(entry_type = 'payout' AND status = 'settled'), false)::boolean AS has_paid_payout,
  COALESCE(BOOL_OR(entry_type = 'payout' AND status = 'failed'), false)::boolean AS has_failed_payout,
  -- A settlement debit is a returned payment, not a settled one.
  COALESCE(BOOL_OR(
    status = 'settled'
    AND entry_type NOT IN ('refund', 'dispute', 'fee')
    AND NOT (entry_type = 'settlement' AND direction = 'debit')
  ), false)::boolean AS has_settled_principal,
  -- A reversed transfer credit is already part of refunded_amount_minor.
  COALESCE(BOOL_OR(
    status = 'reversed'
    AND entry_type NOT IN ('refund', 'dispute', 'fee')
    AND NOT (entry_type = 'transfer' AND direction = 'credit')
  ), false)::boolean AS has_reversed_principal
FROM public.ledger_entries
WHERE tenant_id = $1
  AND environment = $2
  AND source_id = $3
  AND external_object_id = $4
  AND currency = sqlc.arg(currency)::char(3);

-- name: ListLedgerEntriesByTransactionFirstPage :many
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  canonical_event_id,
  external_object_id,
  entry_type,
  direction,
  amount_minor,
  currency,
  status,
  occurred_at,
  metadata,
  movement_key,
  created_at
FROM public.ledger_entries
WHERE tenant_id = $1
  AND environment = $2
  AND source_id = $3
  AND external_object_id = $4
ORDER BY occurred_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: ListLedgerEntriesByTransactionAfterCursor :many
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  canonical_event_id,
  external_object_id,
  entry_type,
  direction,
  amount_minor,
  currency,
  status,
  occurred_at,
  metadata,
  movement_key,
  created_at
FROM public.ledger_entries
WHERE tenant_id = $1
  AND environment = $2
  AND source_id = $3
  AND external_object_id = $4
  AND (occurred_at, id) < (sqlc.arg(cursor_time)::timestamptz, sqlc.arg(cursor_id)::uuid)
ORDER BY occurred_at DESC, id DESC
LIMIT sqlc.arg(page_limit);

-- name: InsertTransactionIfNotExists :one
INSERT INTO public.transactions (
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
ON CONFLICT (tenant_id, environment, source_id, external_object_id) DO NOTHING
RETURNING id;

-- name: GetTransactionForUpdate :one
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata,
  created_at,
  updated_at
FROM public.transactions
WHERE tenant_id = $1
  AND environment = $2
  AND source_id = $3
  AND external_object_id = $4
FOR UPDATE;

-- name: UpdateTransactionProjection :one
UPDATE public.transactions
SET
  direction = $2,
  amount_minor = $3,
  currency = $4,
  status = $5,
  refunded_amount_minor = $6,
  disputed_amount_minor = $7,
  last_canonical_event_id = $8,
  first_occurred_at = $9,
  last_occurred_at = $10,
  metadata = $11,
  updated_at = now()
WHERE id = $1
RETURNING id, updated_at;

-- name: GetTransactionByID :one
SELECT
  id,
  tenant_id,
  environment,
  source_id,
  provider,
  external_object_id,
  direction,
  amount_minor,
  currency,
  status,
  refunded_amount_minor,
  disputed_amount_minor,
  last_canonical_event_id,
  first_occurred_at,
  last_occurred_at,
  metadata,
  created_at,
  updated_at
FROM public.transactions
WHERE id = $1
LIMIT 1;
