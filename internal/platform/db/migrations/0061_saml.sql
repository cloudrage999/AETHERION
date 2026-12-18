-- SAML 2.0 single sign-on (CAP-TEN-009, CAP-INT-003). The IdP's metadata is pasted by an admin
-- (never fetched from a URL by the control plane); assertions must be signed by a certificate in
-- that metadata, answer a request we issued, and are consumed once.
CREATE TABLE saml_configs (
  tenant_id        uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id          text NOT NULL,
  idp_metadata     text NOT NULL,
  idp_entity_id    text NOT NULL,
  email_attribute  text NOT NULL DEFAULT 'mail',
  name_attribute   text NOT NULL DEFAULT 'cn',
  groups_attribute text NOT NULL DEFAULT 'groups',
  group_roles      jsonb NOT NULL DEFAULT '{}',
  default_role     text NOT NULL DEFAULT '',
  allowed_domains  text[] NOT NULL DEFAULT '{}',
  jit              boolean NOT NULL DEFAULT true,
  enabled          boolean NOT NULL DEFAULT true,
  updated_by       text NOT NULL,
  updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE saml_requests (
  state_hash  bytea PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  request_id  text NOT NULL,
  redirect    text NOT NULL DEFAULT '/',
  expires_at  timestamptz NOT NULL
);

CREATE TABLE saml_assertions_seen (
  assertion_hash bytea PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  expires_at     timestamptz NOT NULL
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['saml_configs','saml_requests','saml_assertions_seen']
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
