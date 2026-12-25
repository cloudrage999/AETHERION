-- Hybrid environments (CAP-ENV-009): members an environment uses but does not create.
CREATE TABLE environment_members (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  environment_id uuid NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  mode           text NOT NULL CHECK (mode IN ('observed','imported','customer_managed','external')),
  entity_id      uuid REFERENCES entities(id) ON DELETE SET NULL,
  endpoint       text,
  name           text NOT NULL,
  owner          text NOT NULL DEFAULT '',
  note           text NOT NULL DEFAULT '',
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  removed_at     timestamptz,
  CHECK (mode <> 'external' OR (endpoint IS NOT NULL AND entity_id IS NULL)),
  CHECK (mode = 'external' OR endpoint IS NULL)
);
CREATE UNIQUE INDEX environment_members_entity ON environment_members (environment_id, entity_id) WHERE removed_at IS NULL AND entity_id IS NOT NULL;
CREATE INDEX environment_members_env ON environment_members (tenant_id, environment_id);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['environment_members'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aether_app', t);
    END IF;
  END LOOP;
END $$;

