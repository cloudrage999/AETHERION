-- Auto-remediation of cost waste only for low-risk, pre-approved cases (CAP-FIN-014). A policy is
-- proposed by one person and approved by a different admin or owner before it acts; only
-- low-risk recommendation kinds with a verified, evidenced action are eligible, never production.
ALTER TABLE cost_recommendations DROP CONSTRAINT IF EXISTS cost_recommendations_status_check;
ALTER TABLE cost_recommendations ADD CONSTRAINT cost_recommendations_status_check
  CHECK (status IN ('open','accepted','dismissed','resolved','remediating'));
ALTER TABLE cost_recommendations ADD COLUMN remediation jsonb;
DROP INDEX IF EXISTS cost_recommendations_live;
CREATE UNIQUE INDEX cost_recommendations_live ON cost_recommendations(tenant_id, kind, subject) WHERE status IN ('open','accepted','remediating');

CREATE TABLE cost_remediation_policies (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  kind          text NOT NULL,
  env_types     text[] NOT NULL CHECK (NOT ('production' = ANY(env_types))),
  max_impact    numeric(18,2),
  max_per_run   int NOT NULL CHECK (max_per_run BETWEEN 1 AND 50),
  reason        text NOT NULL,
  status        text NOT NULL CHECK (status IN ('proposed','active','rejected','disabled')),
  proposed_by   text NOT NULL,
  proposer_id   uuid NOT NULL,
  decided_by    text,
  decided_at    timestamptz,
  decision_note text,
  last_run_at   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX cost_remediation_policies_live ON cost_remediation_policies(tenant_id, kind) WHERE status IN ('proposed','active');

ALTER TABLE cost_remediation_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE cost_remediation_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON cost_remediation_policies USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON cost_remediation_policies TO aether_app;
  END IF;
END $$;
