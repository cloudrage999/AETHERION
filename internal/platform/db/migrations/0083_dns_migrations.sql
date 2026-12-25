-- DNS zone, endpoint and certificate migrations (CAP-MIG-033).
CREATE TABLE dns_migrations (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  source_connection_id uuid NOT NULL REFERENCES connections(id),
  target_connection_id uuid NOT NULL REFERENCES connections(id),
  zone                 text NOT NULL,
  input                jsonb NOT NULL,
  status               text NOT NULL DEFAULT 'exporting'
                       CHECK (status IN ('exporting','planned','importing','certifying','completed','failed')),
  report               jsonb,
  import_change_id     uuid REFERENCES change_requests(id) ON DELETE SET NULL,
  cert_change_ids      uuid[],
  evidence_id          uuid,
  error                text,
  created_by           text NOT NULL,
  created_by_user      uuid NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  finished_at          timestamptz,
  UNIQUE (tenant_id, name)
);
CREATE UNIQUE INDEX dns_migrations_running ON dns_migrations (tenant_id, target_connection_id, zone)
  WHERE status IN ('exporting','importing','certifying');
CREATE INDEX dns_migrations_import ON dns_migrations (import_change_id);

ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service','environment_guardrail','migration'));
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dns_migrations'] LOOP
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

