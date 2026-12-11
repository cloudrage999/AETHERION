-- RESILIENCE LAB scenario library (CAP-NEX-028): named failure scenarios and their runs over the
-- live graph. Runs are read-only analyses, kept so results can be compared over time.
CREATE TABLE resilience_scenarios (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  description text NOT NULL DEFAULT '',
  request     jsonb NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT resilience_scenarios_name UNIQUE (tenant_id, name)
);
CREATE TABLE resilience_runs (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  scenario_id uuid NOT NULL REFERENCES resilience_scenarios(id) ON DELETE CASCADE,
  result      jsonb NOT NULL,
  summary     text NOT NULL,
  run_by      text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX resilience_runs_scenario ON resilience_runs(scenario_id, created_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['resilience_scenarios','resilience_runs'] LOOP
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
