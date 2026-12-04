-- Phase 4 (fifth slice): blueprint test harness in ephemeral environments (CAP-ENV-003).
-- A test installs a blueprint version (drafts included) into a short-lived environment through
-- the normal change pipeline, then tears it down. It passes only if both install and verified
-- teardown succeed.
ALTER TABLE environments ADD COLUMN purpose text NOT NULL DEFAULT 'standard'
  CHECK (purpose IN ('standard','blueprint_test'));

CREATE TABLE blueprint_tests (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  blueprint_id    uuid NOT NULL REFERENCES blueprints(id),
  environment_id  uuid REFERENCES environments(id) ON DELETE SET NULL,
  status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running','passed','failed')),
  stage           text NOT NULL DEFAULT 'installing' CHECK (stage IN ('installing','tearing_down','done')),
  applied         boolean,
  torn_down       boolean,
  error           text,
  created_by      uuid REFERENCES users(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);
CREATE INDEX blueprint_tests_blueprint ON blueprint_tests(blueprint_id, created_at DESC);
CREATE INDEX blueprint_tests_environment ON blueprint_tests(environment_id) WHERE status = 'running';

DO $$
BEGIN
  ALTER TABLE blueprint_tests ENABLE ROW LEVEL SECURITY;
  ALTER TABLE blueprint_tests FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON blueprint_tests USING (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
    WITH CHECK (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON blueprint_tests TO aether_app;
  END IF;
END $$;
