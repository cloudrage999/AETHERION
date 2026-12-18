-- Artifact repository migrations (CAP-MIG-026): OCI repositories move from one registry
-- connection to another by content (digest-identical), in repeatable passes; cutover needs a
-- clean verification and a second person's approval. The source registry is only read.
CREATE TABLE registry_migrations (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  source_connection_id uuid NOT NULL,
  target_connection_id uuid NOT NULL,
  repositories         text[] NOT NULL DEFAULT '{}',
  target_prefix        text NOT NULL DEFAULT '',
  status               text NOT NULL CHECK (status IN ('created','syncing','synced','verifying','verified','cutover_pending','cut_over','failed')),
  pass                 int NOT NULL DEFAULT 0,
  sync_result          jsonb,
  verification         jsonb,
  verified_at          timestamptz,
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
CREATE INDEX registry_migrations_tenant ON registry_migrations(tenant_id, created_at DESC);

ALTER TABLE registry_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE registry_migrations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON registry_migrations USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON registry_migrations TO aether_app;
  END IF;
END $$;
