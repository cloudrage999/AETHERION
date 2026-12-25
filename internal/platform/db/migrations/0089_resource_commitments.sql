-- Investor and resource-provider workspace: commitments around resources (CAP-UXW-003).
CREATE TABLE resource_commitments (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  resource_id uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  party       text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('capacity','spend')),
  quantity    int CHECK (quantity > 0),
  amount      numeric(18,2) CHECK (amount > 0),
  currency    char(3),
  starts_on   date NOT NULL,
  ends_on     date NOT NULL,
  reference   text NOT NULL DEFAULT '',
  note        text NOT NULL DEFAULT '',
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (ends_on >= starts_on),
  CHECK ((kind = 'capacity' AND quantity IS NOT NULL AND amount IS NULL) OR (kind = 'spend' AND amount IS NOT NULL AND currency IS NOT NULL AND quantity IS NULL))
);
CREATE INDEX resource_commitments_resource ON resource_commitments (resource_id);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['resource_commitments'] LOOP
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

