-- Model requests that are running. Limits and budgets count them with what they may use, so
-- many requests sent at once cannot all pass a check that only sees finished ones.
CREATE TABLE ai_reservations (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  principal   text NOT NULL,
  tokens      bigint NOT NULL,
  cost        numeric NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL -- after this the server that held it is gone
);
CREATE INDEX ai_reservations_principal ON ai_reservations(tenant_id, principal);
ALTER TABLE ai_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ai_reservations USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON ai_reservations TO aether_app;
  END IF;
END $$;
