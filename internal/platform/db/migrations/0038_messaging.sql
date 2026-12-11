-- Topic and queue explorer (CAP-DAT-009/010): overview and peek requests run by the worker.
-- Peek results hold message payloads (truncated) and are readable only with data:query.
CREATE TABLE msg_requests (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  kind          text NOT NULL CHECK (kind IN ('overview','peek')),
  request       jsonb,
  status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','succeeded','failed')),
  result        jsonb,
  error         text,
  job_id        uuid,
  requested_by  text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX msg_requests_conn ON msg_requests(connection_id, created_at DESC);

ALTER TABLE msg_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE msg_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON msg_requests USING (
  current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON msg_requests TO aether_app;
  END IF;
END $$;
