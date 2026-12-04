-- Remote operations: targets, gateways, just-in-time access, brokered sessions (CAP-ROC-*).

CREATE TABLE rm_gateways (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  name           text NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('guacamole')),
  url            text NOT NULL,
  key_ref        text NOT NULL,
  recording_path text NOT NULL DEFAULT '',
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE rm_targets (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id          text NOT NULL,
  name             text NOT NULL,
  protocol         text NOT NULL CHECK (protocol IN ('ssh','rdp','vnc')),
  host             text NOT NULL,
  port             int NOT NULL,
  username         text NOT NULL DEFAULT '',
  entity_id        uuid,
  tier             text NOT NULL DEFAULT 'development',
  gateway_id       uuid REFERENCES rm_gateways(id) ON DELETE RESTRICT,
  credential_mode  text NOT NULL CHECK (credential_mode IN ('ssh_ca','secret','none')),
  secret_ref       text NOT NULL DEFAULT '',
  require_approval boolean NOT NULL DEFAULT true,
  max_minutes      int NOT NULL DEFAULT 60,
  record           boolean NOT NULL DEFAULT true,
  labels           jsonb NOT NULL DEFAULT '{}',
  created_by       text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE rm_grants (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  target_id    uuid NOT NULL REFERENCES rm_targets(id) ON DELETE CASCADE,
  user_id      uuid NOT NULL,
  requested_by text NOT NULL,
  reason       text NOT NULL,
  minutes      int NOT NULL,
  status       text NOT NULL CHECK (status IN ('pending','approved','denied','expired','revoked')),
  decided_by   text,
  decided_at   timestamptz,
  decision_note text NOT NULL DEFAULT '',
  expires_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rm_grants_user ON rm_grants(tenant_id, user_id, status);

CREATE TABLE rm_sessions (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  grant_id       uuid NOT NULL REFERENCES rm_grants(id) ON DELETE CASCADE,
  target_id      uuid NOT NULL REFERENCES rm_targets(id) ON DELETE CASCADE,
  user_id        uuid NOT NULL,
  actor          text NOT NULL,
  mode           text NOT NULL CHECK (mode IN ('ssh_certificate','gateway')),
  cert_serial    bigint,
  public_key     text NOT NULL DEFAULT '',
  key_fingerprint text NOT NULL DEFAULT '',
  token_nonce    bytea,
  token_sealed   bytea,
  status         text NOT NULL CHECK (status IN ('active','closed','revoked','expired')),
  started_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  ended_at       timestamptz,
  ended_by       text,
  end_reason     text NOT NULL DEFAULT '',
  recording      text NOT NULL DEFAULT '',
  evidence_id    uuid REFERENCES evidence(id)
);
CREATE INDEX rm_sessions_status ON rm_sessions(tenant_id, status, expires_at);

CREATE TABLE rm_ssh_ca (
  tenant_id   uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  public_key  text NOT NULL,
  key_nonce   bytea NOT NULL,
  key_sealed  bytea NOT NULL,
  next_serial bigint NOT NULL DEFAULT 1,
  created_at  timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['rm_gateways','rm_targets','rm_grants','rm_sessions','rm_ssh_ca']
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
