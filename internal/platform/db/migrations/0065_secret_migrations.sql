-- Secret migration by re-issuance (CAP-MIG-030). Only references are stored; values never are.
CREATE TABLE secret_migrations (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  name         text NOT NULL,
  target       text NOT NULL CHECK (target IN ('vault','local')),
  target_path  text NOT NULL,
  status       text NOT NULL CHECK (status IN ('planned','running','completed','completed_with_manual','failed')),
  run_id       uuid,
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);

CREATE TABLE secret_migration_items (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  migration_id  uuid NOT NULL REFERENCES secret_migrations(id) ON DELETE CASCADE,
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  status        text NOT NULL CHECK (status IN ('pending','manual','reissuing','reissued','failed')),
  source_ref    text NOT NULL,
  target_ref    text,
  result        jsonb,
  detail        text,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (migration_id, connection_id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['secret_migrations','secret_migration_items']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aether_app', t);
    END IF;
  END LOOP;
END $$;
