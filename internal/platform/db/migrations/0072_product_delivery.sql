-- Product delivery workflow (CAP-RPF-010, CAP-S2P-013, CAP-S2P-015): promotion stages bound to real
-- environments, and a production readiness gate before the last stage.
ALTER TABLE dl_promotion_paths
  ADD COLUMN require_readiness bool NOT NULL DEFAULT false,
  ADD COLUMN readiness_max_age_hours int NOT NULL DEFAULT 72;

CREATE TABLE dl_stage_targets (
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  service_id     uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  stage          text NOT NULL,
  environment_id uuid NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  input          text NOT NULL,
  value_template text NOT NULL,
  updated_by     text NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, service_id, stage)
);
CREATE UNIQUE INDEX dl_stage_targets_env ON dl_stage_targets (environment_id);

ALTER TABLE dl_deployments
  ADD COLUMN environment_id uuid REFERENCES environments(id) ON DELETE SET NULL,
  ADD COLUMN env_revision int;
CREATE INDEX dl_deployments_env ON dl_deployments (environment_id) WHERE status = 'in_progress';

ALTER TABLE dl_stage_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE dl_stage_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON dl_stage_targets USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON dl_stage_targets TO aether_app;
  END IF;
END $$;

-- Pre-launch readiness profile: production readiness before the first production deployment.
ALTER TABLE readiness_evaluations DROP CONSTRAINT readiness_evaluations_profile_check;
ALTER TABLE readiness_evaluations ADD CONSTRAINT readiness_evaluations_profile_check CHECK (profile IN ('product','prelaunch','production'));
