-- Identity federation: OIDC single sign-on and SCIM 2.0 provisioning (CAP-TEN-008, CAP-TEN-011).

CREATE TABLE idp_configs (
  tenant_id         uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id           text NOT NULL,
  issuer            text NOT NULL,
  client_id         text NOT NULL,
  client_secret_ref text NOT NULL,
  scopes            text[] NOT NULL DEFAULT '{openid,email,profile}',
  groups_claim      text NOT NULL DEFAULT 'groups',
  group_roles       jsonb NOT NULL DEFAULT '{}',
  default_role      text NOT NULL DEFAULT 'viewer',
  allowed_domains   text[] NOT NULL DEFAULT '{}',
  jit               boolean NOT NULL DEFAULT true,
  enabled           boolean NOT NULL DEFAULT true,
  updated_by        text NOT NULL,
  updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE idp_states (
  state_hash  bytea PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  nonce       text NOT NULL,
  verifier    text NOT NULL,
  redirect    text NOT NULL DEFAULT '/',
  expires_at  timestamptz NOT NULL
);

CREATE TABLE idp_codes (
  code_hash   bytea PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);

CREATE TABLE scim_tokens (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  name         text NOT NULL,
  token_hash   bytea NOT NULL UNIQUE,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at   timestamptz
);

CREATE TABLE scim_users (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  external_id text NOT NULL DEFAULT '',
  user_name   text NOT NULL,
  given_name  text NOT NULL DEFAULT '',
  family_name text NOT NULL DEFAULT '',
  active      boolean NOT NULL DEFAULT true,
  version     int NOT NULL DEFAULT 1,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, user_id),
  UNIQUE (tenant_id, user_name)
);

CREATE TABLE scim_groups (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  display_name text NOT NULL,
  external_id  text NOT NULL DEFAULT '',
  members      uuid[] NOT NULL DEFAULT '{}',
  version      int NOT NULL DEFAULT 1,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, display_name)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['idp_configs','idp_states','idp_codes','scim_tokens','scim_users','scim_groups']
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
