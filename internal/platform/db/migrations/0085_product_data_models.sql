-- Product database and API setup (CAP-S2P-008).
CREATE TABLE product_data_models (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  idea_id       uuid NOT NULL REFERENCES product_ideas(id) ON DELETE CASCADE,
  version       int NOT NULL,
  connection_id uuid NOT NULL REFERENCES connections(id),
  schema_name   text NOT NULL,
  entities      jsonb NOT NULL,
  digest        text NOT NULL,
  ddl           text NOT NULL,
  openapi       jsonb NOT NULL,
  status        text NOT NULL CHECK (status IN ('planned','provisioning','ready','failed')),
  result        jsonb,
  mismatches    text[] NOT NULL DEFAULT '{}',
  evidence_id   uuid,
  error         text,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz,
  UNIQUE (idea_id, version)
);
CREATE UNIQUE INDEX product_data_models_running ON product_data_models (idea_id) WHERE status = 'provisioning';
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['product_data_models'] LOOP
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

