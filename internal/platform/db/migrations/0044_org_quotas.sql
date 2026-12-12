-- Organization quotas (CAP-FIN-005), set by platform operators. A missing row means no limit.
CREATE TABLE org_quotas (
  tenant_id   uuid NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('connections','secrets','workspaces','backup_storage_bytes','concurrent_jobs')),
  limit_value bigint NOT NULL CHECK (limit_value >= 0),
  set_by      text NOT NULL,
  set_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, kind)
);

ALTER TABLE org_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_quotas FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_quotas USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on');  -- tenants can read their quotas, never set them
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON org_quotas TO aether_app;
  END IF;
END $$;
