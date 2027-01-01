-- Shared secret references (env:, vault:, plugin:) point at stores that belong to the
-- installation, not to an organization. Without a grant any organization could name another's
-- secret. A platform administrator now allows each organization the references it may use.
SELECT set_config('app.system', 'on', true);
CREATE TABLE secret_ref_grants (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  pattern    text NOT NULL CHECK (pattern ~ '^(env|vault|plugin):.+'),
  reason     text NOT NULL DEFAULT '',
  granted_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, pattern)
);

-- Keep existing installations working: organizations owned by a platform administrator keep
-- everything, others keep exactly the references they use today. Review these after upgrading.
INSERT INTO secret_ref_grants(tenant_id, pattern, reason, granted_by)
  SELECT DISTINCT m.tenant_id, p.pattern, 'owned by a platform administrator at upgrade', 'system:upgrade'
  FROM memberships m JOIN users u ON u.id = m.user_id AND u.is_platform_admin
  CROSS JOIN (VALUES ('env:*'), ('vault:*'), ('plugin:*')) AS p(pattern)
  WHERE m.role = 'owner'
  ON CONFLICT DO NOTHING;
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT table_name, column_name FROM information_schema.columns
    WHERE table_schema = current_schema() AND data_type = 'text'
      AND column_name IN ('secret_ref','key_ref','webhook_secret_ref','token_ref','client_secret_ref','inbound_secret_ref','bind_password_ref','identity_secret_ref')
      AND table_name IN (SELECT table_name FROM information_schema.columns WHERE table_schema = current_schema() AND column_name = 'tenant_id')
  LOOP
    EXECUTE format($q$INSERT INTO secret_ref_grants(tenant_id, pattern, reason, granted_by)
      SELECT DISTINCT tenant_id, %1$I, 'in use at upgrade', 'system:upgrade' FROM %2$I WHERE %1$I ~ '^(env|vault|plugin):.+'
      ON CONFLICT DO NOTHING$q$, c.column_name, c.table_name);
  END LOOP;
END $$;
INSERT INTO secret_ref_grants(tenant_id, pattern, reason, granted_by)
  SELECT DISTINCT a.tenant_id, e.value, 'in use at upgrade', 'system:upgrade' FROM agent_runs a, jsonb_each_text(a.secret_refs) e
  WHERE jsonb_typeof(a.secret_refs) = 'object' AND e.value ~ '^(env|vault|plugin):.+'
  ON CONFLICT DO NOTHING;

-- Organizations may read their grants; only the platform (app.system) writes them.
ALTER TABLE secret_ref_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_ref_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON secret_ref_grants USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on');

-- Growing delay after failed sign-ins, per account and address and, more loosely, per account.
-- The key is a hash, so the table does not list who tried to sign in.
CREATE TABLE login_throttle (
  key           bytea PRIMARY KEY,
  failures      integer NOT NULL,
  blocked_until timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON secret_ref_grants, login_throttle TO aether_app;
  END IF;
END $$;
