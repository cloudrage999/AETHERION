-- Developer self-service (CAP-DEV-013): curated actions over one templated change or
-- environment, and their runs with optional approval.
CREATE TABLE selfservice_actions (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id           text NOT NULL,
  name              text NOT NULL,
  title             text NOT NULL,
  description       text NOT NULL DEFAULT '',
  kind              text NOT NULL CHECK (kind IN ('change','environment')),
  fields            jsonb NOT NULL DEFAULT '[]',
  template          jsonb NOT NULL,
  allowed_roles     text[] NOT NULL,
  requires_approval bool NOT NULL DEFAULT false,
  max_runs_per_day  int NOT NULL DEFAULT 0,
  enabled           bool NOT NULL DEFAULT true,
  version           int NOT NULL DEFAULT 1,
  created_by        text NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE selfservice_runs (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id           text NOT NULL,
  action_id         uuid NOT NULL REFERENCES selfservice_actions(id) ON DELETE CASCADE,
  action_version    int NOT NULL,
  inputs            jsonb NOT NULL,
  rendered          jsonb NOT NULL,
  status            text NOT NULL CHECK (status IN ('awaiting_approval','approved','rejected','submitted','failed')),
  requester         text NOT NULL,
  requester_user_id text NOT NULL DEFAULT '',
  note              text NOT NULL DEFAULT '',
  approver          text,
  decision_note     text,
  decided_at        timestamptz,
  result_kind       text,
  result_id         uuid,
  error             text,
  created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX selfservice_runs_requester ON selfservice_runs (action_id, requester, created_at);

ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service'));

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['selfservice_actions','selfservice_runs'] LOOP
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
