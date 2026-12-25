-- Coexistence of source and target databases by replication (CAP-MIG-018).
CREATE TABLE migration_coexistence (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  source_connection_id uuid NOT NULL REFERENCES connections(id),
  target_connection_id uuid NOT NULL REFERENCES connections(id),
  request              jsonb NOT NULL,
  auto_start           boolean NOT NULL DEFAULT false,
  status               text NOT NULL DEFAULT 'assessing'
                       CHECK (status IN ('assessing','unsafe','assessed','starting','replicating','cutting_over','cut_over','rolling_back','rolled_back','failed')),
  assessment           jsonb,
  replication          jsonb,
  replication_at       timestamptz,
  requested_by         text NOT NULL,
  cutover_by           text,
  note                 text,
  last_error           text,
  evidence_id          uuid,
  created_at           timestamptz NOT NULL DEFAULT now(),
  finished_at          timestamptz,
  UNIQUE (tenant_id, name)
);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['migration_coexistence'] LOOP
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

