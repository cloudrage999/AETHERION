-- Correlated metrics, logs and traces (CAP-OBS-002): one request's exemplars, spans, log lines
-- and metric series, gathered by a worker and kept for the incident or review that asked.
CREATE TABLE obs_correlations (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  input         jsonb NOT NULL,
  status        text NOT NULL CHECK (status IN ('running','succeeded','failed')),
  result        jsonb,
  error         text,
  incident_id   uuid,
  run_id        uuid,
  requested_by  text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX obs_correlations_recent ON obs_correlations (tenant_id, created_at DESC);

ALTER TABLE obs_correlations ENABLE ROW LEVEL SECURITY;
ALTER TABLE obs_correlations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON obs_correlations USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON obs_correlations TO aether_app;
  END IF;
END $$;
