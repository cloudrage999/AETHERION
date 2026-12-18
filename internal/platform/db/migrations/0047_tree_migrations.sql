-- File and object storage migrations (CAP-MIG-022): a directory tree moves from one file-store
-- connection to another in verified passes; the source is only read, and cutover needs a
-- second person's approval after a full hash comparison.
CREATE TABLE tree_migrations (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  source_connection_id uuid NOT NULL,
  source_dir           text NOT NULL,
  target_connection_id uuid NOT NULL,
  target_dir           text NOT NULL,
  verify               text NOT NULL CHECK (verify IN ('readback','size')),
  allow_unencrypted    boolean NOT NULL DEFAULT false,
  bandwidth_bps        bigint NOT NULL DEFAULT 0,
  status               text NOT NULL CHECK (status IN ('created','inventorying','inventoried','copying','copied','verifying','verified',
                                                       'cutover_pending','cut_over','failed')),
  pending_jobs         int NOT NULL DEFAULT 0,
  pass                 int NOT NULL DEFAULT 0,
  inventory            jsonb,
  verification         jsonb,
  run_id               uuid,
  cutover_requested_by text,
  cutover_reason       text,
  decided_by           text,
  decision_note        text,
  evidence_id          uuid,
  error                text,
  created_by           text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tree_migration_files (
  migration_id uuid NOT NULL REFERENCES tree_migrations(id) ON DELETE CASCADE,
  tenant_id    uuid NOT NULL,
  path         text NOT NULL,
  size         bigint NOT NULL,
  state        text NOT NULL CHECK (state IN ('pending','copied','same','failed')),
  sha256       text,
  verified     text CHECK (verified IN ('match','mismatch','error')),
  error        text,
  pass         int NOT NULL DEFAULT 0,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (migration_id, path)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tree_migrations','tree_migration_files'] LOOP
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
