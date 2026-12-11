-- ENGINEERING BENCHMARK (CAP-NEX-031/032, CAP-REL-003): benchmark definitions and their runs,
-- each run with its full conditions and its comparison against earlier comparable runs.
CREATE TABLE benchmarks (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  name          text NOT NULL,
  description   text NOT NULL DEFAULT '',
  connection_id uuid REFERENCES connections(id) ON DELETE CASCADE,
  request       jsonb NOT NULL,
  tolerance_pct int NOT NULL DEFAULT 10 CHECK (tolerance_pct BETWEEN 1 AND 100),
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT benchmarks_name UNIQUE (tenant_id, name)
);
CREATE TABLE bench_runs (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  benchmark_id uuid NOT NULL REFERENCES benchmarks(id) ON DELETE CASCADE,
  status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','succeeded','failed')),
  result       jsonb,
  comparison   jsonb,
  error        text,
  job_id       uuid,
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE INDEX bench_runs_benchmark ON bench_runs(benchmark_id, created_at DESC);
CREATE UNIQUE INDEX bench_runs_one_active ON bench_runs(benchmark_id) WHERE status = 'queued';

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['benchmarks','bench_runs'] LOOP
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
