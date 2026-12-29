-- +goose Up
-- Convert public.raw_events to monthly range partitioning by created_at while preserving
-- existing rows, composite PK (created_at, id), tenant FORCE ROW LEVEL SECURITY,
-- bronze_app least-privilege grants and append-only triggers across parent and child partitions.

DROP TRIGGER IF EXISTS trg_raw_events_append_only ON public.raw_events;

ALTER TABLE public.raw_events RENAME TO raw_events_legacy;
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

-- Pre-create current and next UTC month partitions before copying existing rows.
SELECT public.ensure_raw_events_partition(now());
SELECT public.ensure_raw_events_partition(now() + interval '1 month');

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

-- +goose Down
DROP FUNCTION IF EXISTS public.ensure_raw_events_partition(TIMESTAMPTZ);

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
