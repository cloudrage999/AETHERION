-- Product and production readiness evaluations (CAP-RPF-011, CAP-S2P-014).
CREATE TABLE readiness_evaluations (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  service_id    uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  profile       text NOT NULL CHECK (profile IN ('product','production')),
  verdict       text NOT NULL CHECK (verdict IN ('ready','not_ready')),
  passed        int NOT NULL,
  total         int NOT NULL,
  blocking      text[] NOT NULL,
  checks        jsonb NOT NULL,
  inputs        jsonb NOT NULL,
  evidence_id   uuid,
  evaluated_by  text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX readiness_evaluations_recent ON readiness_evaluations (tenant_id, service_id, created_at DESC);

ALTER TABLE readiness_evaluations ENABLE ROW LEVEL SECURITY;
ALTER TABLE readiness_evaluations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON readiness_evaluations USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON readiness_evaluations TO aether_app;
  END IF;
END $$;
