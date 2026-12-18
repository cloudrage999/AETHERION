-- Repository initialization from stack profiles (CAP-S2P-006, CAP-S2P-011).
CREATE TABLE repo_inits (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  connection_id uuid NOT NULL REFERENCES connections(id),
  repository    text NOT NULL,
  branch        text NOT NULL,
  language      text NOT NULL,
  spec          jsonb NOT NULL,
  files         text[] NOT NULL,
  status        text NOT NULL CHECK (status IN ('pushing','initialized','failed')),
  commit        text,
  error         text,
  requested_by  text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  completed_at  timestamptz
);
CREATE INDEX repo_inits_repo ON repo_inits (tenant_id, connection_id, repository);

ALTER TABLE repo_inits ENABLE ROW LEVEL SECURITY;
ALTER TABLE repo_inits FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON repo_inits USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON repo_inits TO aether_app;
  END IF;
END $$;
