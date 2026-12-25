-- Provider replacement (CAP-MIG-034): move future work from one connection to another.
CREATE TABLE provider_replacements (
  id                 uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id            text NOT NULL,
  name               text NOT NULL,
  from_connection_id uuid NOT NULL REFERENCES connections(id),
  to_connection_id   uuid NOT NULL REFERENCES connections(id),
  status             text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','approved','applied','rolled_back')),
  plan               jsonb NOT NULL,
  reason             text NOT NULL,
  created_by         text NOT NULL,
  approved_by        text,
  approved_at        timestamptz,
  applied_by         text,
  applied_at         timestamptz,
  rewritten          int NOT NULL DEFAULT 0,
  rolled_back_at     timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  CHECK (from_connection_id <> to_connection_id)
);
CREATE UNIQUE INDEX provider_replacements_name ON provider_replacements (tenant_id, name);
CREATE TABLE provider_replacement_items (
  id             bigserial PRIMARY KEY,
  replacement_id uuid NOT NULL REFERENCES provider_replacements(id) ON DELETE CASCADE,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  tbl            text NOT NULL,
  row_id         uuid NOT NULL,
  old_value      jsonb NOT NULL
);
CREATE INDEX provider_replacement_items_r ON provider_replacement_items (replacement_id);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['provider_replacements','provider_replacement_items'] LOOP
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

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT USAGE, SELECT ON SEQUENCE provider_replacement_items_id_seq TO aether_app;
  END IF;
END $$;
