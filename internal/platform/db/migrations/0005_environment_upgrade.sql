-- Phase 4 (third slice): in-place blueprint upgrade and rollback of a running environment
-- (CAP-ENV-005 upgrade/rollback steps).

ALTER TABLE environments DROP CONSTRAINT environments_status_check;
ALTER TABLE environments ADD CONSTRAINT environments_status_check
  CHECK (status IN ('provisioning','ready','failed','upgrading','tearing_down','torn_down','teardown_failed'));
ALTER TABLE environments ADD COLUMN revision int NOT NULL DEFAULT 1;

-- retire: the resource is not part of the environment's current revision and is removed (torn
-- down, retained or superseded) once the new revision is applied. removed_at marks it finished;
-- removed rows are kept as history.
ALTER TABLE environment_resources DROP CONSTRAINT environment_resources_status_check;
ALTER TABLE environment_resources ADD CONSTRAINT environment_resources_status_check
  CHECK (status IN ('pending','applying','applied','failed','skipped',
                    'tearing_down','torn_down','teardown_failed','retained','superseded'));
ALTER TABLE environment_resources ADD COLUMN retire boolean NOT NULL DEFAULT false;
ALTER TABLE environment_resources ADD COLUMN removed_at timestamptz;

-- Every install, upgrade and rollback is a numbered revision with the plan that produced it.
CREATE TABLE environment_revisions (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  environment_id  uuid NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  revision        int NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('install','upgrade','rollback')),
  blueprint_id    uuid NOT NULL REFERENCES blueprints(id),
  inputs          jsonb NOT NULL DEFAULT '{}',
  bindings        jsonb NOT NULL DEFAULT '{}',
  plan            jsonb NOT NULL DEFAULT '[]',
  status          text NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress','succeeded','failed')),
  reason          text NOT NULL DEFAULT '',
  created_by      uuid REFERENCES users(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  UNIQUE (environment_id, revision)
);

-- Existing environments get their install recorded as revision 1.
INSERT INTO environment_revisions(id, tenant_id, cell_id, environment_id, revision, kind, blueprint_id, inputs, bindings, status, created_by, created_at, finished_at)
SELECT gen_random_uuid(), tenant_id, cell_id, id, 1, 'install', blueprint_id, inputs, bindings,
       CASE WHEN status IN ('provisioning') THEN 'in_progress' WHEN status = 'failed' THEN 'failed' ELSE 'succeeded' END,
       created_by, created_at, CASE WHEN status = 'provisioning' THEN NULL ELSE updated_at END
FROM environments;

DO $$
BEGIN
  ALTER TABLE environment_revisions ENABLE ROW LEVEL SECURITY;
  ALTER TABLE environment_revisions FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON environment_revisions USING (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
    WITH CHECK (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON environment_revisions TO aether_app;
  END IF;
END $$;
