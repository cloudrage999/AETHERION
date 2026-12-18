-- Data analyses with DuckDB in the build sandbox (CAP-INT-089, CAP-DAT-013, CAP-DAT-014): files
-- from a file store connection loaded into DuckDB, profiled, and queried with one read-only
-- statement after file and network access are turned off.
CREATE TABLE analyses (
  id                    uuid PRIMARY KEY,
  tenant_id             uuid NOT NULL,
  cell_id               text NOT NULL,
  source_connection_id  uuid NOT NULL,
  builder_connection_id uuid NOT NULL,
  image                 text NOT NULL,
  inputs                jsonb NOT NULL,
  sql                   text NOT NULL,
  max_rows              integer NOT NULL,
  status                text NOT NULL CHECK (status IN ('running','succeeded','failed')),
  result                jsonb,
  input_bytes           bigint,
  exit_code             integer,
  image_digest          text,
  sandbox               jsonb,
  log                   text,
  error                 text,
  evidence_id           uuid,
  run_id                uuid,
  requested_by          text NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  finished_at           timestamptz
);
CREATE INDEX analyses_recent ON analyses (tenant_id, created_at DESC);

ALTER TABLE analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE analyses FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON analyses USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON analyses TO aether_app;
  END IF;
END $$;
