-- +goose Up
ALTER TABLE public.api_keys DROP CONSTRAINT api_keys_scopes_check;
ALTER TABLE public.api_keys ADD CONSTRAINT api_keys_scopes_check CHECK (
  cardinality(scopes) > 0
  AND scopes <@ ARRAY['admin', 'read', 'ingest', 'replay', 'payload']::TEXT[]
);
ALTER TABLE public.api_keys ADD CONSTRAINT api_keys_tenant_env_id_unique UNIQUE (tenant_id, environment, id);
ALTER TABLE public.api_keys ADD COLUMN created_by_key_id UUID;
ALTER TABLE public.api_keys ADD CONSTRAINT fk_api_keys_created_by
  FOREIGN KEY (tenant_id, environment, created_by_key_id)
  REFERENCES public.api_keys (tenant_id, environment, id)
  ON DELETE RESTRICT;
CREATE POLICY api_keys_bootstrap_insert ON public.api_keys
  FOR INSERT TO bronze_migrator
  WITH CHECK (created_by_key_id IS NULL);

-- +goose Down
DROP POLICY api_keys_bootstrap_insert ON public.api_keys;
ALTER TABLE public.api_keys DROP CONSTRAINT fk_api_keys_created_by;
ALTER TABLE public.api_keys DROP COLUMN created_by_key_id;
ALTER TABLE public.api_keys DROP CONSTRAINT api_keys_tenant_env_id_unique;
-- FORCE RLS leaves the migrator no UPDATE policy, so the UPDATE would silently match nothing.
ALTER TABLE public.api_keys NO FORCE ROW LEVEL SECURITY;
UPDATE public.api_keys
SET
  revoked_at = CASE WHEN cardinality(array_remove(scopes, 'payload')) = 0 THEN COALESCE(revoked_at, now()) ELSE revoked_at END,
  scopes = CASE WHEN cardinality(array_remove(scopes, 'payload')) = 0 THEN ARRAY['read'] ELSE array_remove(scopes, 'payload') END,
  updated_at = now()
WHERE 'payload' = ANY (scopes);
ALTER TABLE public.api_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE public.api_keys DROP CONSTRAINT api_keys_scopes_check;
ALTER TABLE public.api_keys ADD CONSTRAINT api_keys_scopes_check CHECK (
  cardinality(scopes) > 0
  AND scopes <@ ARRAY['admin', 'read', 'ingest', 'replay']::TEXT[]
);
