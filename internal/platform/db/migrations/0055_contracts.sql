-- API contract testing (CAP-CQS-014): OpenAPI or Swagger contracts per repository, commit and
-- name, compared with the latest contract of the same name from another commit. The quality gate
-- can require that no contract change breaks existing consumers.
CREATE TABLE cq_contracts (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL,
  cell_id           text NOT NULL,
  repo              text NOT NULL,
  commit_sha        text NOT NULL,
  run_id            uuid,
  name              text NOT NULL,
  format            text NOT NULL,
  title             text NOT NULL DEFAULT '',
  version           text NOT NULL DEFAULT '',
  operations        integer NOT NULL,
  spec              bytea NOT NULL,
  baseline_id       uuid,
  compatible        boolean NOT NULL,
  breaking_count    integer NOT NULL DEFAULT 0,
  nonbreaking_count integer NOT NULL DEFAULT 0,
  report            jsonb,
  evidence_id       uuid,
  created_by        text NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cq_contracts_repo ON cq_contracts(tenant_id, repo, name, created_at DESC);

ALTER TABLE cq_gates ADD COLUMN require_compatible_contracts boolean NOT NULL DEFAULT false;

ALTER TABLE cq_contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cq_contracts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON cq_contracts USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON cq_contracts TO aether_app;
  END IF;
END $$;
