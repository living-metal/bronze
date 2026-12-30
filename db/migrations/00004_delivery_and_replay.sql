-- +goose Up
-- Routes, immutable route revisions, logical deliveries, per-attempt history, dead letters
-- and circuit breaker state (v0.3.0 / Issue #5).
-- Executed by bronze_migrator (table owner); runtime API and workers connect as bronze_app (NOBYPASSRLS).

-- 1. Routes: current configuration of one outbound destination.
CREATE TABLE public.routes (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  name TEXT NOT NULL CHECK (char_length(trim(name)) > 0),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'disabled')),
  destination_url TEXT NOT NULL CHECK (char_length(trim(destination_url)) > 0),
  payload_mode TEXT NOT NULL DEFAULT 'canonical' CHECK (payload_mode IN ('canonical', 'raw')),
  filter JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(filter) = 'object'),
  signing_secret_ciphertext BYTEA NOT NULL CHECK (octet_length(signing_secret_ciphertext) > 0),
  key_version INTEGER NOT NULL DEFAULT 1 CHECK (key_version > 0),
  secondary_secret_ciphertext BYTEA CHECK (secondary_secret_ciphertext IS NULL OR octet_length(secondary_secret_ciphertext) > 0),
  secondary_key_version INTEGER CHECK (secondary_key_version IS NULL OR secondary_key_version > 0),
  secret_rotated_at TIMESTAMPTZ,
  max_attempts INTEGER NOT NULL DEFAULT 10 CHECK (max_attempts BETWEEN 1 AND 50),
  timeout_ms INTEGER NOT NULL DEFAULT 10000 CHECK (timeout_ms BETWEEN 500 AND 60000),
  max_concurrency INTEGER NOT NULL DEFAULT 10 CHECK (max_concurrency BETWEEN 1 AND 256),
  rate_limit_per_sec INTEGER NOT NULL DEFAULT 100 CHECK (rate_limit_per_sec BETWEEN 1 AND 10000),
  breaker_failure_threshold INTEGER NOT NULL DEFAULT 5 CHECK (breaker_failure_threshold BETWEEN 1 AND 100),
  breaker_cooldown_seconds INTEGER NOT NULL DEFAULT 30 CHECK (breaker_cooldown_seconds BETWEEN 1 AND 3600),
  current_revision INTEGER NOT NULL DEFAULT 1 CHECK (current_revision > 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT routes_secondary_secret_version_pair
    CHECK ((secondary_secret_ciphertext IS NULL) = (secondary_key_version IS NULL)),
  CONSTRAINT routes_tenant_env_id_unique UNIQUE (tenant_id, environment, id)
);

CREATE INDEX idx_routes_tenant_env_status
  ON public.routes (tenant_id, environment, status, created_at DESC, id DESC);

CREATE TRIGGER trg_routes_no_delete
  BEFORE DELETE OR TRUNCATE ON public.routes
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.routes FORCE ROW LEVEL SECURITY;

CREATE POLICY routes_tenant_isolation ON public.routes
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

REVOKE ALL ON TABLE public.routes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.routes TO bronze_app;

-- 2. Route Revisions: the exact delivery settings each logical delivery was planned under (strictly append-only).
-- Signing secrets stay on routes, so rotating one does not leave old ciphertext in history.
CREATE TABLE public.route_revisions (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  route_id UUID NOT NULL,
  revision INTEGER NOT NULL CHECK (revision > 0),
  destination_url TEXT NOT NULL CHECK (char_length(trim(destination_url)) > 0),
  payload_mode TEXT NOT NULL CHECK (payload_mode IN ('canonical', 'raw')),
  filter JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(filter) = 'object'),
  max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 50),
  timeout_ms INTEGER NOT NULL CHECK (timeout_ms BETWEEN 500 AND 60000),
  max_concurrency INTEGER NOT NULL CHECK (max_concurrency BETWEEN 1 AND 256),
  rate_limit_per_sec INTEGER NOT NULL CHECK (rate_limit_per_sec BETWEEN 1 AND 10000),
  breaker_failure_threshold INTEGER NOT NULL CHECK (breaker_failure_threshold BETWEEN 1 AND 100),
  breaker_cooldown_seconds INTEGER NOT NULL CHECK (breaker_cooldown_seconds BETWEEN 1 AND 3600),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT route_revisions_tenant_env_route_rev_unique UNIQUE (tenant_id, environment, route_id, revision),
  CONSTRAINT fk_route_revisions_route
    FOREIGN KEY (tenant_id, environment, route_id)
    REFERENCES public.routes (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE TRIGGER trg_route_revisions_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.route_revisions
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.route_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.route_revisions FORCE ROW LEVEL SECURITY;

CREATE POLICY route_revisions_tenant_isolation ON public.route_revisions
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

REVOKE ALL ON TABLE public.route_revisions FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.route_revisions TO bronze_app;

-- 3. Deliveries: one logical delivery of one canonical event to one route. A replay is a new row that
-- names its parent, batch, actor and reason, so it never adds attempts to the original.
-- raw_event_id has no foreign key: split_raw_events_default_partition() moves receipts between
-- partitions, and the canonical event already guarantees that the receipt exists.
CREATE TABLE public.deliveries (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  route_id UUID NOT NULL,
  route_revision INTEGER NOT NULL CHECK (route_revision > 0),
  canonical_event_id UUID NOT NULL,
  raw_event_id UUID NOT NULL,
  raw_event_created_at TIMESTAMPTZ NOT NULL,
  idempotency_key TEXT NOT NULL CHECK (char_length(trim(idempotency_key)) > 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (
    status IN ('pending', 'in_flight', 'snoozed', 'paused', 'delivered', 'dlq')
  ),
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts INTEGER NOT NULL CHECK (max_attempts BETWEEN 1 AND 50),
  circuit_deferral_count INTEGER NOT NULL DEFAULT 0 CHECK (circuit_deferral_count >= 0),
  has_uncertain_attempt BOOLEAN NOT NULL DEFAULT false,
  next_attempt_at TIMESTAMPTZ,
  last_attempt_at TIMESTAMPTZ,
  delivered_at TIMESTAMPTZ,
  last_status_code INTEGER,
  last_error TEXT NOT NULL DEFAULT '',
  parent_delivery_id UUID,
  replay_batch_id UUID,
  replay_actor TEXT NOT NULL DEFAULT '',
  replay_reason TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT deliveries_tenant_env_id_unique UNIQUE (tenant_id, environment, id),
  CONSTRAINT deliveries_replay_fields_consistent CHECK (
    (parent_delivery_id IS NULL AND replay_batch_id IS NULL AND replay_actor = '' AND replay_reason = '')
    OR (
      parent_delivery_id IS NOT NULL
      AND replay_batch_id IS NOT NULL
      AND char_length(trim(replay_actor)) > 0
      AND char_length(trim(replay_reason)) > 0
    )
  ),
  CONSTRAINT fk_deliveries_route_revision
    FOREIGN KEY (tenant_id, environment, route_id, route_revision)
    REFERENCES public.route_revisions (tenant_id, environment, route_id, revision)
    ON DELETE RESTRICT,
  CONSTRAINT fk_deliveries_canonical_event
    FOREIGN KEY (tenant_id, environment, canonical_event_id)
    REFERENCES public.canonical_events (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_deliveries_parent
    FOREIGN KEY (tenant_id, environment, parent_delivery_id)
    REFERENCES public.deliveries (tenant_id, environment, id)
    ON DELETE RESTRICT
);

-- One original delivery per event and route, and one replay per parent within a batch.
CREATE UNIQUE INDEX uq_deliveries_original_event_route
  ON public.deliveries (tenant_id, environment, canonical_event_id, route_id)
  WHERE parent_delivery_id IS NULL;
CREATE UNIQUE INDEX uq_deliveries_replay_batch_parent
  ON public.deliveries (tenant_id, environment, replay_batch_id, parent_delivery_id)
  WHERE replay_batch_id IS NOT NULL;
CREATE INDEX idx_deliveries_tenant_env_created
  ON public.deliveries (tenant_id, environment, created_at DESC, id DESC);
CREATE INDEX idx_deliveries_route_status
  ON public.deliveries (tenant_id, environment, route_id, status, created_at DESC, id DESC);
CREATE INDEX idx_deliveries_canonical_event
  ON public.deliveries (tenant_id, environment, canonical_event_id, created_at DESC, id DESC);

CREATE TRIGGER trg_deliveries_no_delete
  BEFORE DELETE OR TRUNCATE ON public.deliveries
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deliveries FORCE ROW LEVEL SECURITY;

CREATE POLICY deliveries_tenant_isolation ON public.deliveries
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

REVOKE ALL ON TABLE public.deliveries FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.deliveries TO bronze_app;

-- 4. Delivery Attempts: one row per finished or uncertain HTTP attempt (strictly append-only).
CREATE TABLE public.delivery_attempts (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  delivery_id UUID NOT NULL,
  route_id UUID NOT NULL,
  route_revision INTEGER NOT NULL CHECK (route_revision > 0),
  attempt_number INTEGER NOT NULL CHECK (attempt_number > 0),
  outcome TEXT NOT NULL CHECK (outcome IN ('delivered', 'failed', 'timeout', 'ssrf_blocked', 'uncertain')),
  http_status INTEGER,
  response_snippet TEXT NOT NULL DEFAULT '' CHECK (octet_length(response_snippet) <= 4096),
  error_message TEXT NOT NULL DEFAULT '' CHECK (octet_length(error_message) <= 2048),
  duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
  started_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT delivery_attempts_unique_number UNIQUE (tenant_id, environment, delivery_id, attempt_number),
  CONSTRAINT fk_delivery_attempts_delivery
    FOREIGN KEY (tenant_id, environment, delivery_id)
    REFERENCES public.deliveries (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE TRIGGER trg_delivery_attempts_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.delivery_attempts
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.delivery_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.delivery_attempts FORCE ROW LEVEL SECURITY;

CREATE POLICY delivery_attempts_tenant_isolation ON public.delivery_attempts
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

REVOKE ALL ON TABLE public.delivery_attempts FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE public.delivery_attempts TO bronze_app;

-- 5. DLQ Entries: deliveries that were given up on, with replay bookkeeping.
CREATE TABLE public.dlq_entries (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  delivery_id UUID NOT NULL,
  route_id UUID NOT NULL,
  canonical_event_id UUID NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'replayed')),
  failure_reason TEXT NOT NULL CHECK (char_length(trim(failure_reason)) > 0),
  last_http_status INTEGER,
  attempt_count INTEGER NOT NULL CHECK (attempt_count >= 0), -- 0 when an open circuit deferred every try
  replayed_count INTEGER NOT NULL DEFAULT 0 CHECK (replayed_count >= 0),
  last_replayed_at TIMESTAMPTZ,
  last_replayed_by TEXT NOT NULL DEFAULT '',
  last_replay_reason TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT dlq_entries_tenant_env_delivery_unique UNIQUE (tenant_id, environment, delivery_id),
  CONSTRAINT fk_dlq_entries_delivery
    FOREIGN KEY (tenant_id, environment, delivery_id)
    REFERENCES public.deliveries (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_dlq_entries_route
    FOREIGN KEY (tenant_id, environment, route_id)
    REFERENCES public.routes (tenant_id, environment, id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_dlq_entries_canonical_event
    FOREIGN KEY (tenant_id, environment, canonical_event_id)
    REFERENCES public.canonical_events (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_dlq_entries_tenant_env_status_created
  ON public.dlq_entries (tenant_id, environment, status, created_at DESC, id DESC);
CREATE INDEX idx_dlq_entries_route_status_created
  ON public.dlq_entries (tenant_id, environment, route_id, status, created_at DESC, id DESC);

CREATE TRIGGER trg_dlq_entries_no_delete
  BEFORE DELETE OR TRUNCATE ON public.dlq_entries
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_append_only_mutation();

ALTER TABLE public.dlq_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dlq_entries FORCE ROW LEVEL SECURITY;

CREATE POLICY dlq_entries_tenant_isolation ON public.dlq_entries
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

REVOKE ALL ON TABLE public.dlq_entries FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.dlq_entries TO bronze_app;

-- 6. Route Breaker State: shared circuit breaker state and rate window counter, one row per route.
CREATE TABLE public.route_breaker_state (
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  route_id UUID NOT NULL,
  state TEXT NOT NULL DEFAULT 'closed' CHECK (state IN ('closed', 'open', 'half_open')),
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  cooldown_until TIMESTAMPTZ,
  window_started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  window_count INTEGER NOT NULL DEFAULT 0 CHECK (window_count >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment, route_id),
  CONSTRAINT fk_route_breaker_state_route
    FOREIGN KEY (tenant_id, environment, route_id)
    REFERENCES public.routes (tenant_id, environment, id)
    ON DELETE RESTRICT
);

ALTER TABLE public.route_breaker_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.route_breaker_state FORCE ROW LEVEL SECURITY;

CREATE POLICY route_breaker_state_tenant_isolation ON public.route_breaker_state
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

REVOKE ALL ON TABLE public.route_breaker_state FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE public.route_breaker_state TO bronze_app;

-- 7. Route Breaker Leases: per-attempt concurrency and half-open probe leases with expiry so
-- crashed workers release slots automatically and duplicate Release calls are idempotent.
CREATE TABLE public.route_breaker_leases (
  lease_token UUID PRIMARY KEY,
  tenant_id UUID NOT NULL,
  environment TEXT NOT NULL CHECK (environment IN ('sandbox', 'live')),
  route_id UUID NOT NULL,
  is_probe BOOLEAN NOT NULL DEFAULT false,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT fk_route_breaker_leases_route
    FOREIGN KEY (tenant_id, environment, route_id)
    REFERENCES public.routes (tenant_id, environment, id)
    ON DELETE RESTRICT
);

CREATE INDEX idx_route_breaker_leases_route_expires
  ON public.route_breaker_leases (tenant_id, environment, route_id, expires_at);

ALTER TABLE public.route_breaker_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.route_breaker_leases FORCE ROW LEVEL SECURITY;

CREATE POLICY route_breaker_leases_tenant_isolation ON public.route_breaker_leases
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

REVOKE ALL ON TABLE public.route_breaker_leases FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON TABLE public.route_breaker_leases TO bronze_app;

-- +goose Down
DROP TABLE IF EXISTS public.route_breaker_leases;
DROP TABLE IF EXISTS public.route_breaker_state;
DROP TABLE IF EXISTS public.dlq_entries;
DROP TABLE IF EXISTS public.delivery_attempts;
DROP TABLE IF EXISTS public.deliveries;
DROP TABLE IF EXISTS public.route_revisions;
DROP TABLE IF EXISTS public.routes;
