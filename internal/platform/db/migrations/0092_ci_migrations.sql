-- CI/CD pipeline migrations (CAP-MIG-027).
CREATE TABLE ci_migrations (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  name            text NOT NULL,
  input           jsonb NOT NULL,
  status          text NOT NULL DEFAULT 'exporting' CHECK (status IN ('exporting','planned','commit','activate','validate','disable_source','completed','failed')),
  report          jsonb,
  steps           jsonb NOT NULL DEFAULT '[]',
  evidence_id     uuid,
  error           text,
  created_by      text NOT NULL,
  created_by_user uuid NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);
CREATE UNIQUE INDEX ci_migrations_name ON ci_migrations (tenant_id, name);
CREATE INDEX ci_migrations_steps ON ci_migrations USING gin (steps jsonb_path_ops);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ci_migrations'] LOOP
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

