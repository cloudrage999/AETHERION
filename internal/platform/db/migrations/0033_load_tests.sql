-- Performance and load test results (CAP-CQS-016): k6 summaries per repository, commit and test
-- name, compared with the previous run of the same test, and an optional quality-gate check.
CREATE TABLE cq_load_tests (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL,
  cell_id        text NOT NULL,
  repo           text NOT NULL,
  commit_sha     text NOT NULL,
  run_id         uuid,
  name           text NOT NULL,
  tool           text NOT NULL DEFAULT 'k6',
  requests       bigint NOT NULL,
  rps            double precision NOT NULL,
  p95_ms         double precision NOT NULL,
  p99_ms         double precision NOT NULL,
  avg_ms         double precision NOT NULL,
  error_rate     double precision NOT NULL,
  thresholds_ok  boolean NOT NULL,
  failed         text[] NOT NULL DEFAULT '{}',
  baseline_id    uuid,
  p95_change_pct double precision,
  evidence_id    uuid,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cq_load_tests_repo ON cq_load_tests(tenant_id, repo, name, created_at DESC);

ALTER TABLE cq_gates ADD COLUMN require_load_test boolean NOT NULL DEFAULT false;
ALTER TABLE cq_gates ADD COLUMN max_p95_regression_pct double precision;

ALTER TABLE cq_load_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE cq_load_tests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON cq_load_tests USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON cq_load_tests TO aether_app;
  END IF;
END $$;
