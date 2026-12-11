-- Developer workspaces (CAP-DEV-002..007, CAP-DEV-010): browser IDEs on a Docker host with a
-- persistent home, snapshots, quotas, TTL and idle stop. The access token is sealed with the
-- master key; the worker receives it from the credential broker, never in a job.
CREATE TABLE workspace_settings (
  tenant_id         uuid PRIMARY KEY,
  cell_id           text NOT NULL,
  connection_id     uuid REFERENCES connections(id) ON DELETE SET NULL,
  images            jsonb NOT NULL DEFAULT '{}',
  forwarder_image   text NOT NULL DEFAULT '',
  helper_image      text NOT NULL DEFAULT 'alpine:3.20',
  bind_address      text NOT NULL DEFAULT '127.0.0.1',
  access_host       text NOT NULL DEFAULT '127.0.0.1',
  max_per_user      int  NOT NULL DEFAULT 2,
  max_cpus          numeric NOT NULL DEFAULT 4,
  max_memory_mb     int  NOT NULL DEFAULT 8192,
  default_ttl_hours int  NOT NULL DEFAULT 72,
  max_ttl_hours     int  NOT NULL DEFAULT 720,
  idle_stop_minutes int  NOT NULL DEFAULT 60,
  allow_egress      boolean NOT NULL DEFAULT false,
  updated_by        text NOT NULL,
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE workspaces (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  cell_id          text NOT NULL,
  name             text NOT NULL,
  host_name        text NOT NULL,
  owner            text NOT NULL,
  connection_id    uuid NOT NULL REFERENCES connections(id),
  ide              text NOT NULL,
  image            text NOT NULL,
  cpus             numeric NOT NULL,
  memory_mb        int NOT NULL,
  allow_egress     boolean NOT NULL DEFAULT false,
  status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','stopped','failed','deleted')),
  pending_action   text,
  stop_reason      text,
  host_port        int,
  token_nonce      bytea NOT NULL,
  token_ct         bytea NOT NULL,
  expires_at       timestamptz NOT NULL,
  last_activity_at timestamptz NOT NULL DEFAULT now(),
  last_traffic     bigint NOT NULL DEFAULT 0,
  error            text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX workspaces_name ON workspaces(tenant_id, name) WHERE status <> 'deleted';
CREATE UNIQUE INDEX workspaces_host_name ON workspaces(host_name);
CREATE INDEX workspaces_owner ON workspaces(tenant_id, owner) WHERE status <> 'deleted';
CREATE TABLE workspace_snapshots (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  workspace_id uuid NOT NULL REFERENCES workspaces(id),
  name         text NOT NULL,
  volume       text,
  status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','failed','deleted')),
  error        text,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['workspace_settings','workspaces','workspace_snapshots'] LOOP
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
