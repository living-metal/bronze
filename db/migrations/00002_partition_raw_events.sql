-- +goose Up
-- 1. Convert public.raw_events to monthly range partitioning by created_at while preserving
--    100% of existing rows across all tenants under ACCESS EXCLUSIVE lock, verifying exact
--    row counts before dropping the legacy table, and enforcing FORCE ROW LEVEL SECURITY
--    and append-only triggers on the parent, default partition and every monthly partition.
-- 2. Add public.ensure_raw_events_partitions(INTEGER) for ongoing advance partition creation.
-- 3. Add public.lock_tenant_for_ingest() so bronze_app can take a transaction-scoped FOR SHARE
--    lock on the active tenant row without holding UPDATE privilege on public.tenants.

LOCK TABLE public.raw_events IN ACCESS EXCLUSIVE MODE;

DROP TRIGGER IF EXISTS trg_raw_events_append_only ON public.raw_events;

ALTER TABLE public.raw_events RENAME TO raw_events_legacy;
-- Temporarily disable RLS on the exclusively locked legacy table inside this migration
-- transaction so bronze_migrator (table owner) reads and copies all tenant rows without loss.
ALTER TABLE public.raw_events_legacy DISABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_events_legacy DROP CONSTRAINT IF EXISTS fk_raw_events_source;
DROP INDEX IF EXISTS public.idx_raw_events_tenant_env_created;
DROP INDEX IF EXISTS public.idx_raw_events_tenant_env_id;
DROP INDEX IF EXISTS public.idx_raw_events_source_external_id;

CREATE TABLE public.raw_events (
  id UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  external_event_id TEXT NOT NULL CHECK (char_length(trim(external_event_id)) > 0),
  provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{1,63}$'),
  provider_event_type TEXT NOT NULL DEFAULT '',
  headers JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(headers) = 'object'),
  payload BYTEA NOT NULL CHECK (octet_length(payload) > 0),
  payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256) = 32),
  content_type TEXT NOT NULL DEFAULT 'application/json',
  request_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (created_at, id),
  CONSTRAINT fk_raw_events_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT
) PARTITION BY RANGE (created_at);

CREATE INDEX idx_raw_events_tenant_env_created
  ON public.raw_events (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_raw_events_tenant_env_id
  ON public.raw_events (tenant_id, environment, id);
CREATE INDEX idx_raw_events_source_external_id
  ON public.raw_events (tenant_id, environment, source_id, external_event_id);

CREATE TABLE public.raw_events_default
  PARTITION OF public.raw_events DEFAULT;

REVOKE ALL ON TABLE public.raw_events_default FROM PUBLIC;
ALTER TABLE public.raw_events_default ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_events_default FORCE ROW LEVEL SECURITY;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.ensure_raw_events_partition(p_month TIMESTAMPTZ)
RETURNS TEXT
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_start TIMESTAMPTZ := date_trunc('month', p_month AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
  v_end   TIMESTAMPTZ := (date_trunc('month', p_month AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC';
  v_name  TEXT := format('raw_events_y%sm%s', to_char(v_start AT TIME ZONE 'UTC', 'YYYY'), to_char(v_start AT TIME ZONE 'UTC', 'MM'));
BEGIN
  IF to_regclass(format('public.%I', v_name)) IS NULL THEN
    EXECUTE format(
      'CREATE TABLE public.%I PARTITION OF public.raw_events FOR VALUES FROM (%L) TO (%L)',
      v_name,
      v_start,
      v_end
    );
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC', v_name);
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', v_name);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', v_name);
    EXECUTE format(
      'CREATE TRIGGER trg_%I_append_only_stmt BEFORE UPDATE OR DELETE OR TRUNCATE ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION public.prevent_append_only_mutation()',
      v_name,
      v_name
    );
  END IF;
  RETURN v_name;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.ensure_raw_events_partition(TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ensure_raw_events_partition(TIMESTAMPTZ) TO bronze_migrator;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.ensure_raw_events_partitions(p_months_ahead INTEGER DEFAULT 12)
RETURNS INTEGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_i INTEGER;
  v_count INTEGER := 0;
BEGIN
  IF p_months_ahead < 0 THEN
    RAISE EXCEPTION 'p_months_ahead must be non-negative, got %', p_months_ahead;
  END IF;
  FOR v_i IN 0..p_months_ahead LOOP
    PERFORM public.ensure_raw_events_partition(now() + make_interval(months => v_i));
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.ensure_raw_events_partitions(INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ensure_raw_events_partitions(INTEGER) TO bronze_migrator;

-- Transactionally move any receipts that spilled into public.raw_events_default for p_month
-- into a dedicated monthly child partition while preserving exact row counts, FORCE ROW LEVEL
-- SECURITY and append-only triggers on both partitions.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.split_raw_events_default_partition(p_month TIMESTAMPTZ)
RETURNS BIGINT
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_start    TIMESTAMPTZ := date_trunc('month', p_month AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
  v_end      TIMESTAMPTZ := (date_trunc('month', p_month AT TIME ZONE 'UTC') + interval '1 month') AT TIME ZONE 'UTC';
  v_name     TEXT := format('raw_events_y%sm%s', to_char(v_start AT TIME ZONE 'UTC', 'YYYY'), to_char(v_start AT TIME ZONE 'UTC', 'MM'));
  v_moved    BIGINT := 0;
  v_deleted  BIGINT := 0;
  v_inserted BIGINT := 0;
BEGIN
  LOCK TABLE public.raw_events IN ACCESS EXCLUSIVE MODE;

  IF to_regclass(format('public.%I', v_name)) IS NOT NULL THEN
    RETURN 0;
  END IF;

  ALTER TABLE public.raw_events_default DISABLE TRIGGER USER;
  ALTER TABLE public.raw_events_default DISABLE ROW LEVEL SECURITY;

  CREATE TABLE public._raw_events_split_stage (LIKE public.raw_events);
  REVOKE ALL ON TABLE public._raw_events_split_stage FROM PUBLIC;

  INSERT INTO public._raw_events_split_stage
  SELECT *
  FROM public.raw_events_default
  WHERE created_at >= v_start AND created_at < v_end;
  GET DIAGNOSTICS v_moved = ROW_COUNT;

  DELETE FROM public.raw_events_default
  WHERE created_at >= v_start AND created_at < v_end;
  GET DIAGNOSTICS v_deleted = ROW_COUNT;

  IF v_deleted <> v_moved THEN
    RAISE EXCEPTION 'split_raw_events_default_partition delete mismatch: staged=% deleted=%', v_moved, v_deleted;
  END IF;

  ALTER TABLE public.raw_events_default ENABLE ROW LEVEL SECURITY;
  ALTER TABLE public.raw_events_default FORCE ROW LEVEL SECURITY;
  ALTER TABLE public.raw_events_default ENABLE TRIGGER USER;

  PERFORM public.ensure_raw_events_partition(v_start);

  IF v_moved > 0 THEN
    EXECUTE format('ALTER TABLE public.%I DISABLE ROW LEVEL SECURITY', v_name);
    EXECUTE format('INSERT INTO public.%I SELECT * FROM public._raw_events_split_stage', v_name);
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    IF v_inserted <> v_moved THEN
      RAISE EXCEPTION 'split_raw_events_default_partition insert mismatch: staged=% inserted=%', v_moved, v_inserted;
    END IF;
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', v_name);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', v_name);
  END IF;

  DROP TABLE public._raw_events_split_stage;
  RETURN v_moved;
END;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.split_raw_events_default_partition(TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.split_raw_events_default_partition(TIMESTAMPTZ) TO bronze_migrator;

-- Pre-create partitions for every month present in existing receipts plus 12 months ahead.
SELECT public.ensure_raw_events_partition(m)
FROM (
  SELECT DISTINCT (date_trunc('month', created_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AS m
  FROM public.raw_events_legacy
) AS existing_months;

SELECT public.ensure_raw_events_partitions(12);

INSERT INTO public.raw_events (
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
)
SELECT
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
FROM public.raw_events_legacy;

-- Verify exact row preservation across all tenants before dropping the legacy table.
-- +goose StatementBegin
DO $$
DECLARE
  v_src BIGINT;
  v_dst BIGINT;
BEGIN
  SELECT count(*) INTO v_src FROM public.raw_events_legacy;
  SELECT count(*) INTO v_dst FROM public.raw_events;
  IF v_src <> v_dst THEN
    RAISE EXCEPTION 'raw_events migration row count mismatch: legacy=% partitioned=%', v_src, v_dst;
  END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE public.raw_events_legacy;

-- Statement-level BEFORE UPDATE/DELETE/TRUNCATE triggers block any mutation statement
-- immediately (even 0-row statements under FORCE ROW LEVEL SECURITY) on the parent,
-- default partition and each monthly child partition created by ensure_raw_events_partition.
CREATE TRIGGER trg_raw_events_append_only_stmt
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.raw_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

-- Row-level BEFORE UPDATE/DELETE triggers on a partitioned parent automatically clone
-- onto all existing and future child partitions in PostgreSQL 16+.
CREATE TRIGGER trg_raw_events_append_only_row
  BEFORE UPDATE OR DELETE ON public.raw_events
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_append_only_mutation();

CREATE TRIGGER trg_raw_events_default_append_only_stmt
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.raw_events_default
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.raw_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_events FORCE ROW LEVEL SECURITY;

CREATE POLICY raw_events_tenant_isolation ON public.raw_events
  FOR ALL
  TO bronze_app
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  );

REVOKE ALL ON TABLE public.raw_events FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.raw_events TO bronze_app;

-- Narrow SECURITY DEFINER helper letting bronze_app acquire a transaction-scoped FOR SHARE
-- lock on the active tenant row during webhook acceptance while keeping public.tenants
-- strictly SELECT-only for bronze_app.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.lock_tenant_for_ingest()
RETURNS TEXT
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT t.status
  FROM public.tenants t
  WHERE t.id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND NULLIF(current_setting('app.environment', true), '') IN ('sandbox', 'live')
  FOR SHARE OF t;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.lock_tenant_for_ingest() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lock_tenant_for_ingest() TO bronze_app, bronze_migrator;

-- +goose Down
LOCK TABLE public.raw_events IN ACCESS EXCLUSIVE MODE;

DROP FUNCTION IF EXISTS public.lock_tenant_for_ingest();
DROP FUNCTION IF EXISTS public.split_raw_events_default_partition(TIMESTAMPTZ);
DROP FUNCTION IF EXISTS public.ensure_raw_events_partitions(INTEGER);
DROP FUNCTION IF EXISTS public.ensure_raw_events_partition(TIMESTAMPTZ);

-- Disable RLS on the exclusively locked parent inside this transaction so bronze_migrator
-- reads and preserves 100% of rows across all tenants before dropping the partitioned table.
ALTER TABLE public.raw_events DISABLE ROW LEVEL SECURITY;

CREATE TABLE public.raw_events_unpartitioned (
  id UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  source_id UUID NOT NULL,
  external_event_id TEXT NOT NULL CHECK (char_length(trim(external_event_id)) > 0),
  provider TEXT NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_]{1,63}$'),
  provider_event_type TEXT NOT NULL DEFAULT '',
  headers JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(headers) = 'object'),
  payload BYTEA NOT NULL CHECK (octet_length(payload) > 0),
  payload_sha256 BYTEA NOT NULL CHECK (octet_length(payload_sha256) = 32),
  content_type TEXT NOT NULL DEFAULT 'application/json',
  request_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (created_at, id)
);

INSERT INTO public.raw_events_unpartitioned (
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
)
SELECT
  id,
  created_at,
  tenant_id,
  environment,
  source_id,
  external_event_id,
  provider,
  provider_event_type,
  headers,
  payload,
  payload_sha256,
  content_type,
  request_id
FROM public.raw_events;

-- +goose StatementBegin
DO $$
DECLARE
  v_src BIGINT;
  v_dst BIGINT;
BEGIN
  SELECT count(*) INTO v_src FROM public.raw_events;
  SELECT count(*) INTO v_dst FROM public.raw_events_unpartitioned;
  IF v_src <> v_dst THEN
    RAISE EXCEPTION 'raw_events rollback row count mismatch: partitioned=% unpartitioned=%', v_src, v_dst;
  END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE public.raw_events CASCADE;

ALTER TABLE public.raw_events_unpartitioned RENAME TO raw_events;
ALTER TABLE public.raw_events
  ADD CONSTRAINT fk_raw_events_source
    FOREIGN KEY (tenant_id, environment, source_id)
    REFERENCES public.sources (tenant_id, environment, id)
    ON DELETE RESTRICT;

CREATE INDEX idx_raw_events_tenant_env_created
  ON public.raw_events (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_raw_events_tenant_env_id
  ON public.raw_events (tenant_id, environment, id);
CREATE INDEX idx_raw_events_source_external_id
  ON public.raw_events (tenant_id, environment, source_id, external_event_id);

CREATE TRIGGER trg_raw_events_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.raw_events
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.raw_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_events FORCE ROW LEVEL SECURITY;

CREATE POLICY raw_events_tenant_isolation ON public.raw_events
  FOR ALL
  TO bronze_app
  USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    AND environment = NULLIF(current_setting('app.environment', true), '')
  );

REVOKE ALL ON TABLE public.raw_events FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.raw_events TO bronze_app;
