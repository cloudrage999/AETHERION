-- Artifact repositories in container registries (CAP-DEL-005).
CREATE TABLE artifact_repositories (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  name          text NOT NULL,
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  repository    text NOT NULL,
  protect_tags  text[] NOT NULL DEFAULT '{}',
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (connection_id, repository)
);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['artifact_repositories'] LOOP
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

