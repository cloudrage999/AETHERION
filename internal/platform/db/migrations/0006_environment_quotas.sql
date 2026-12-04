-- Phase 4 (fourth slice): environment quotas (CAP-ENV-011 quota part). A quota applies to every
-- environment type (env_type NULL) or to one type. Limits left NULL are not enforced.
CREATE TABLE environment_quotas (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id           text NOT NULL,
  env_type          text,
  max_environments  int CHECK (max_environments >= 0),
  max_per_owner     int CHECK (max_per_owner >= 0),
  max_resources     int CHECK (max_resources >= 0),
  max_ttl_hours     int CHECK (max_ttl_hours > 0),
  description       text NOT NULL DEFAULT '',
  created_by        uuid REFERENCES users(id),
  created_at        timestamptz NOT NULL DEFAULT now(),
  CHECK (num_nonnulls(max_environments, max_per_owner, max_resources, max_ttl_hours) > 0)
);
CREATE UNIQUE INDEX environment_quotas_scope ON environment_quotas(tenant_id, coalesce(env_type, '*'));

DO $$
BEGIN
  ALTER TABLE environment_quotas ENABLE ROW LEVEL SECURITY;
  ALTER TABLE environment_quotas FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON environment_quotas USING (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
    WITH CHECK (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON environment_quotas TO aether_app;
  END IF;
END $$;
