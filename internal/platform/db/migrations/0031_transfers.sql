-- Worker-side server-to-server transfers (CAP-TRF-001..004): data moves between two file-store
-- connections inside a worker and never through the control plane or a browser. Progress is
-- reported with job heartbeats.
ALTER TABLE jobs ADD COLUMN progress jsonb;

CREATE TABLE transfers (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  cell_id              text NOT NULL,
  source_connection_id uuid NOT NULL REFERENCES connections(id),
  source_path          text NOT NULL,
  target_connection_id uuid NOT NULL REFERENCES connections(id),
  target_path          text NOT NULL,
  status               text NOT NULL CHECK (status IN ('running','succeeded','failed','cancelled')),
  overwrite            boolean NOT NULL DEFAULT false,
  verify               text NOT NULL DEFAULT 'readback' CHECK (verify IN ('readback','size')),
  bandwidth_bps        bigint NOT NULL DEFAULT 0,
  expected_sha256      text NOT NULL DEFAULT '',
  allow_unencrypted    boolean NOT NULL DEFAULT false,
  reason               text NOT NULL DEFAULT '',
  bytes                bigint,
  sha256               text,
  resumed_from         bigint,
  verified_by          text,
  source_encrypted     boolean,
  target_encrypted     boolean,
  duration_ms          bigint,
  attempts             int NOT NULL DEFAULT 0,
  error                text,
  run_id               uuid,
  job_id               uuid,
  evidence_id          uuid,
  requested_by         text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  completed_at         timestamptz
);
CREATE INDEX transfers_tenant ON transfers(tenant_id, created_at DESC);

-- Per-organization limits: bytes per rolling day and a bandwidth ceiling per transfer.
CREATE TABLE transfer_settings (
  tenant_id          uuid PRIMARY KEY,
  cell_id            text NOT NULL,
  daily_bytes_limit  bigint NOT NULL DEFAULT 107374182400,
  max_bandwidth_bps  bigint NOT NULL DEFAULT 0,
  require_encryption boolean NOT NULL DEFAULT true,
  updated_by         text NOT NULL DEFAULT 'system',
  updated_at         timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['transfers','transfer_settings']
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
