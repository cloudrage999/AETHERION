-- Environment guardrails: budget, network policy and workload identity (CAP-ENV-011).
CREATE TABLE env_guardrails (
  environment_id          uuid PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
  tenant_id               uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id                 text NOT NULL,
  budget_id               uuid REFERENCES budgets(id) ON DELETE SET NULL,
  network                 jsonb,
  network_connection_id   uuid REFERENCES connections(id) ON DELETE SET NULL,
  network_change_id       uuid REFERENCES change_requests(id) ON DELETE SET NULL,
  network_status          text CHECK (network_status IN ('pending','applied','failed','removing','removed','remove_failed')),
  identity_account_id     uuid,
  identity_token_id       uuid,
  identity_secret_ref     text,
  identity_role           text,
  identity_expires_at     timestamptz,
  identity_revoked_at     timestamptz,
  updated_by              text NOT NULL,
  updated_at              timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX env_guardrails_change ON env_guardrails (network_change_id);

ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service','environment_guardrail'));
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['env_guardrails'] LOOP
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

