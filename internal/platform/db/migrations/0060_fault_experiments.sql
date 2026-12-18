-- Fault-injection experiments (CAP-NEX-029): isolated (never production, opted-in targets only),
-- authorized (a second person approves) and bounded (one fault, at most 10 minutes, auto-abort).
CREATE TABLE fault_experiments (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  name          text NOT NULL,
  hypothesis    text NOT NULL DEFAULT '',
  environment   text NOT NULL CHECK (environment <> 'production'),
  connection_id uuid NOT NULL,
  definition    jsonb NOT NULL,
  status        text NOT NULL CHECK (status IN ('pending_approval','running','completed','aborted','failed','rejected')),
  result        jsonb,
  error         text,
  requested_by  text NOT NULL,
  requester_id  uuid NOT NULL,
  approved_by   text,
  evidence_id   uuid,
  run_id        uuid,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX fault_experiments_recent ON fault_experiments (tenant_id, created_at DESC);

ALTER TABLE fault_experiments ENABLE ROW LEVEL SECURITY;
ALTER TABLE fault_experiments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON fault_experiments USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON fault_experiments TO aether_app;
  END IF;
END $$;
