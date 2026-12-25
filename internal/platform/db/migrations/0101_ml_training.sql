-- Training runs, MLOps promotion and the training queue (CAP-AIC-011, CAP-AIC-012, CAP-AIC-013).
CREATE TABLE ml_training_settings (
  tenant_id      uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  max_concurrent int NOT NULL DEFAULT 1 CHECK (max_concurrent BETWEEN 1 AND 32),
  updated_by     text NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE ml_training_runs (
  id                    uuid PRIMARY KEY,
  tenant_id             uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id               text NOT NULL,
  name                  text NOT NULL,
  git_connection_id     uuid NOT NULL REFERENCES connections(id),
  repository            text NOT NULL,
  ref                   text NOT NULL,
  path                  text NOT NULL,
  command               text[] NOT NULL,
  params                jsonb NOT NULL DEFAULT '{}',
  builder_connection_id uuid NOT NULL REFERENCES connections(id),
  image                 text NOT NULL,
  timeout_s             int NOT NULL,
  memory_mb             int NOT NULL,
  cpus                  numeric(5,2) NOT NULL,
  tracker_connection_id uuid NOT NULL REFERENCES connections(id),
  experiment            text NOT NULL,
  register_model        text,
  gate                  jsonb,
  promote_alias         text,
  priority              int NOT NULL DEFAULT 0 CHECK (priority BETWEEN 0 AND 9),
  status                text NOT NULL CHECK (status IN ('queued','running','succeeded','gate_failed','failed','cancelled')),
  run_id                uuid,
  commit_sha            text,
  exit_code             int,
  timed_out             boolean NOT NULL DEFAULT false,
  log                   text,
  image_digest          text,
  sandbox               jsonb,
  metrics               jsonb,
  gate_result           jsonb,
  tracker_run_id        text,
  model_version         text,
  model_files           int,
  promotion_change_id   uuid,
  evidence_id           uuid,
  error                 text,
  requested_by          text NOT NULL,
  requester_user_id     uuid,
  created_at            timestamptz NOT NULL DEFAULT now(),
  started_at            timestamptz,
  finished_at           timestamptz
);
CREATE INDEX ml_training_runs_queue ON ml_training_runs (tenant_id, status, priority DESC, created_at);

ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service','environment_guardrail','brokerage','mlops'));

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ml_training_settings','ml_training_runs'] LOOP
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

