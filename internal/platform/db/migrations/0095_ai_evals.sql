-- Model evaluation (CAP-AIC-007) and AI observability (CAP-AIC-008).
CREATE TABLE ai_eval_suites (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  name           text NOT NULL,
  description    text NOT NULL DEFAULT '',
  classification text NOT NULL DEFAULT 'internal',
  cases          jsonb NOT NULL,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ai_eval_suites_name ON ai_eval_suites (tenant_id, name);
CREATE TABLE ai_eval_runs (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  suite_id     uuid NOT NULL REFERENCES ai_eval_suites(id) ON DELETE CASCADE,
  models       text[] NOT NULL,
  baseline_id  uuid REFERENCES ai_eval_runs(id) ON DELETE SET NULL,
  status       text NOT NULL DEFAULT 'running' CHECK (status IN ('running','completed','failed')),
  summary      jsonb NOT NULL DEFAULT '[]',
  results      jsonb NOT NULL DEFAULT '[]',
  error        text,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE INDEX ai_eval_runs_suite ON ai_eval_runs (tenant_id, suite_id, created_at DESC);
CREATE INDEX ai_requests_alias_time ON ai_requests (tenant_id, alias, created_at);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ai_eval_suites','ai_eval_runs'] LOOP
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

