-- Work migrations (CAP-MIG-031): issues, milestones and wiki pages imported from a forge
-- into work items and the knowledge center, re-runnable without duplicates.
CREATE TABLE work_imports (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  connection_id uuid NOT NULL REFERENCES connections(id),
  repository    text NOT NULL,
  dry_run       bool NOT NULL DEFAULT false,
  options       jsonb NOT NULL DEFAULT '{}',
  status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','done','failed')),
  report        jsonb,
  evidence_id   uuid REFERENCES evidence(id),
  error         text,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE UNIQUE INDEX work_imports_one_pending ON work_imports (tenant_id, connection_id, repository) WHERE status = 'pending';

-- work_import_refs maps a source object (a milestone title or a wiki page) to what it became.
CREATE TABLE work_import_refs (
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  system     text NOT NULL,
  repository text NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('milestone','page')),
  ext_key    text NOT NULL,
  local_ref  text NOT NULL,
  digest     text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, system, repository, kind, ext_key)
);

ALTER TABLE pm_comments ADD COLUMN ext_id text;
CREATE UNIQUE INDEX pm_comments_ext ON pm_comments (item_id, ext_id) WHERE ext_id IS NOT NULL;
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['work_imports','work_import_refs'] LOOP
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
