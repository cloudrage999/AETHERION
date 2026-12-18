-- Data lineage (CAP-DAT-012, CAP-MIG-011): OpenLineage run events from external pipelines.
-- Lineage of AETHERION's own migrations and transfers is derived from their records.
CREATE TABLE lineage_events (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  run_id       text NOT NULL,
  event_type   text NOT NULL,
  event_time   timestamptz NOT NULL,
  job_ns       text NOT NULL,
  job_name     text NOT NULL,
  producer     text NOT NULL DEFAULT '',
  inputs       int NOT NULL DEFAULT 0,
  outputs      int NOT NULL DEFAULT 0,
  received_by  text NOT NULL,
  received_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, run_id, event_type, event_time)
);

CREATE TABLE lineage_datasets (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  ns          text NOT NULL,
  name        text NOT NULL,
  fields      jsonb NOT NULL DEFAULT '[]',
  first_seen  timestamptz NOT NULL DEFAULT now(),
  last_seen   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, ns, name)
);

CREATE TABLE lineage_edges (
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  job_ns       text NOT NULL,
  job_name     text NOT NULL,
  in_ns        text NOT NULL,
  in_name      text NOT NULL,
  out_ns       text NOT NULL,
  out_name     text NOT NULL,
  columns      jsonb NOT NULL DEFAULT '[]',
  last_run_id  text NOT NULL,
  last_state   text NOT NULL,
  last_time    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, job_ns, job_name, in_ns, in_name, out_ns, out_name)
);
CREATE INDEX lineage_edges_in ON lineage_edges (tenant_id, in_ns, in_name);
CREATE INDEX lineage_edges_out ON lineage_edges (tenant_id, out_ns, out_name);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['lineage_events','lineage_datasets','lineage_edges']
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
