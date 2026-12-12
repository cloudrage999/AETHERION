-- Deployment verification from outside the cluster (CAP-DEL-012): probes run on a worker,
-- and a failed verification can fail the deployment step, which rolls back.
CREATE TABLE dl_verifications (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  deployment_id uuid NOT NULL REFERENCES dl_deployments(id),
  step_index    int NOT NULL,
  probes        jsonb NOT NULL,
  advance       boolean NOT NULL DEFAULT false,
  status        text NOT NULL CHECK (status IN ('running','passed','failed','error')),
  results       jsonb,
  error         text,
  outcome       text,  -- what happened to the step: advanced, failed, step_moved, not_advanced
  run_id        uuid,
  evidence_id   uuid,
  requested_by  text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX dl_verifications_deployment ON dl_verifications (deployment_id, created_at DESC);

ALTER TABLE dl_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE dl_verifications FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON dl_verifications USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON dl_verifications TO aether_app;
  END IF;
END $$;
