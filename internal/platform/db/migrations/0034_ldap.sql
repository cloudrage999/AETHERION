-- LDAP directories (CAP-TEN-010, CAP-INT-004): one directory per organization for sign-in with
-- directory credentials and group-to-role mapping. Only a reference to the bind password is stored.
CREATE TABLE idp_ldap (
  tenant_id         uuid PRIMARY KEY,
  cell_id           text NOT NULL,
  url               text NOT NULL,
  start_tls         boolean NOT NULL DEFAULT false,
  ca_cert           text NOT NULL DEFAULT '',
  bind_dn           text NOT NULL,
  bind_password_ref text NOT NULL,
  user_base_dn      text NOT NULL,
  user_filter       text NOT NULL,
  email_attr        text NOT NULL DEFAULT 'mail',
  name_attr         text NOT NULL DEFAULT 'cn',
  group_base_dn     text NOT NULL DEFAULT '',
  group_filter      text NOT NULL,
  group_name_attr   text NOT NULL DEFAULT 'cn',
  group_roles       jsonb NOT NULL DEFAULT '{}',
  default_role      text NOT NULL DEFAULT '',
  jit               boolean NOT NULL DEFAULT true,
  enabled           boolean NOT NULL DEFAULT true,
  updated_by        text NOT NULL,
  updated_at        timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE idp_ldap ENABLE ROW LEVEL SECURITY;
ALTER TABLE idp_ldap FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON idp_ldap USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON idp_ldap TO aether_app;
  END IF;
END $$;
