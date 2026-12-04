-- Delivery: pipelines and runs, test reports, releases, promotion paths, gated deployments with
-- progressive strategies and rollback, and commit-to-runtime lineage
-- (CAP-DEL-001/002/004/006/007/008/009/010/011/013/014/015, CAP-PRJ-002/003, CAP-DEV-017).

CREATE TABLE dl_pipelines (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  name           text NOT NULL,
  service_id     uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  repo           text NOT NULL DEFAULT '',
  provider       text NOT NULL CHECK (provider IN ('github_actions','gitlab_ci','jenkins','tekton','woodpecker','generic')),
  webhook_secret_ref text,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE dl_runs (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  pipeline_id uuid NOT NULL REFERENCES dl_pipelines(id) ON DELETE CASCADE,
  external_id text NOT NULL,
  number      int,
  commit_sha  text NOT NULL DEFAULT '',
  ref         text NOT NULL DEFAULT '',
  status      text NOT NULL CHECK (status IN ('queued','running','succeeded','failed','cancelled')),
  url         text NOT NULL DEFAULT '',
  triggered_by text NOT NULL DEFAULT '',
  stages      jsonb NOT NULL DEFAULT '[]',
  source      text NOT NULL,
  started_at  timestamptz,
  finished_at timestamptz,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (pipeline_id, external_id)
);
CREATE INDEX dl_runs_commit ON dl_runs(tenant_id, commit_sha);
CREATE INDEX dl_runs_pipeline ON dl_runs(pipeline_id, updated_at DESC);

CREATE TABLE dl_run_artifacts (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  run_id      uuid NOT NULL REFERENCES dl_runs(id) ON DELETE CASCADE,
  artifact_id uuid NOT NULL REFERENCES sc_artifacts(id) ON DELETE CASCADE,
  PRIMARY KEY (run_id, artifact_id)
);

CREATE TABLE dl_test_reports (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  run_id      uuid NOT NULL REFERENCES dl_runs(id) ON DELETE CASCADE,
  name        text NOT NULL,
  tool        text NOT NULL,
  tests       int NOT NULL,
  failures    int NOT NULL,
  errors      int NOT NULL,
  skipped     int NOT NULL,
  duration_s  double precision NOT NULL,
  failed_cases jsonb NOT NULL DEFAULT '[]',
  evidence_id uuid REFERENCES evidence(id),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE dl_releases (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  service_id  uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  version     text NOT NULL,
  notes       text NOT NULL DEFAULT '',
  run_id      uuid REFERENCES dl_runs(id) ON DELETE SET NULL,
  db_migration jsonb,
  status      text NOT NULL CHECK (status IN ('draft','approved','withdrawn')),
  created_by  text NOT NULL,
  approved_by text,
  approved_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, service_id, version)
);

CREATE TABLE dl_release_artifacts (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  release_id  uuid NOT NULL REFERENCES dl_releases(id) ON DELETE CASCADE,
  artifact_id uuid NOT NULL REFERENCES sc_artifacts(id),
  PRIMARY KEY (release_id, artifact_id)
);

CREATE TABLE dl_promotion_paths (
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  service_id uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  stages     text[] NOT NULL CHECK (cardinality(stages) BETWEEN 1 AND 10),
  backup_policy_id uuid,
  backup_max_age_hours int NOT NULL DEFAULT 24,
  updated_by text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, service_id)
);

CREATE TABLE dl_deployments (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  service_id    uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  release_id    uuid NOT NULL REFERENCES dl_releases(id),
  stage         text NOT NULL,
  strategy      text NOT NULL CHECK (strategy IN ('rolling','blue_green','canary')),
  steps         jsonb NOT NULL DEFAULT '[]',
  step_index    int NOT NULL DEFAULT 0,
  status        text NOT NULL CHECK (status IN ('blocked','in_progress','succeeded','failed','rolled_back','superseded')),
  gates         jsonb NOT NULL DEFAULT '[]',
  rollback_of   uuid REFERENCES dl_deployments(id),
  previous_id   uuid REFERENCES dl_deployments(id),
  reason        text NOT NULL DEFAULT '',
  evidence_id   uuid REFERENCES evidence(id),
  started_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX dl_deployments_stage ON dl_deployments(service_id, stage, created_at DESC);
CREATE UNIQUE INDEX dl_deployments_active ON dl_deployments(service_id, stage) WHERE status = 'in_progress';

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dl_pipelines','dl_runs','dl_run_artifacts','dl_test_reports','dl_releases','dl_release_artifacts','dl_promotion_paths','dl_deployments']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aether_app', t);
    END IF;
  END LOOP;
END $$;
