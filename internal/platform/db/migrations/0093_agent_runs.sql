-- Sandboxed agent runs with an egress gate and a secret broker (CAP-AIF-009).
CREATE TABLE agent_sandbox_settings (
  tenant_id      uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  connection_id  uuid NOT NULL,
  gate_image     text NOT NULL,
  uplink_network text NOT NULL DEFAULT 'bridge',
  image_prefixes text[] NOT NULL DEFAULT '{}',
  max_cpus       numeric NOT NULL DEFAULT 1,
  max_memory_mb  int NOT NULL DEFAULT 512,
  max_timeout_s  int NOT NULL DEFAULT 900,
  updated_by     text NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE agent_runs (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  agent_id      uuid NOT NULL,
  image         text NOT NULL,
  command       text[] NOT NULL DEFAULT '{}',
  egress        text[] NOT NULL DEFAULT '{}',
  secret_refs   jsonb NOT NULL DEFAULT '{}',
  cpus          numeric NOT NULL,
  memory_mb     int NOT NULL,
  timeout_s     int NOT NULL,
  token_nonce   bytea NOT NULL,
  token_ct      bytea NOT NULL,
  status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','succeeded','failed','timed_out','error')),
  result        jsonb,
  error         text,
  run_id        uuid,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX agent_runs_agent ON agent_runs (tenant_id, agent_id, created_at DESC);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_sandbox_settings','agent_runs'] LOOP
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

