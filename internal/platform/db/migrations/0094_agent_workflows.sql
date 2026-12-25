-- Controlled multi-agent orchestration (CAP-AIF-012).
CREATE TABLE agent_workflows (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  name         text NOT NULL,
  steps        jsonb NOT NULL,
  current      int NOT NULL DEFAULT 0,
  status       text NOT NULL DEFAULT 'running' CHECK (status IN ('running','awaiting_approval','succeeded','failed','cancelled')),
  error        text,
  decisions    jsonb NOT NULL DEFAULT '[]',
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
ALTER TABLE agent_runs ADD COLUMN workflow_id uuid REFERENCES agent_workflows(id) ON DELETE SET NULL;
ALTER TABLE agent_runs ADD COLUMN step int NOT NULL DEFAULT 0;
CREATE INDEX agent_runs_workflow ON agent_runs (workflow_id, step);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_workflows'] LOOP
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

