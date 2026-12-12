-- Customer-managed keys (CAP-SEC-016). A tenant with BYOK has a data key (DEK) wrapped by a
-- key in the customer's own Transit-compatible key service; its local secrets are encrypted
-- with the DEK instead of the platform master key. Only the wrapped DEK is stored.

CREATE TABLE tenant_kms (
  tenant_id     uuid PRIMARY KEY,
  cell_id       text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('transit')),
  addr          text NOT NULL,
  mount         text NOT NULL,
  key_name      text NOT NULL,
  token_nonce   bytea NOT NULL,       -- the key service token, sealed by the master key
  token_ct      bytea NOT NULL,
  status        text NOT NULL CHECK (status IN ('active','disabled')),
  active_key_id uuid,
  enabled_by    text NOT NULL,
  enabled_at    timestamptz NOT NULL DEFAULT now(),
  rotated_at    timestamptz,
  disabled_at   timestamptz,
  last_ok_at    timestamptz,
  last_error    text,
  last_error_at timestamptz
);

CREATE TABLE tenant_data_keys (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  wrapped     text NOT NULL,          -- vault:vN:... from the customer's key service
  kek_version int NOT NULL,
  status      text NOT NULL CHECK (status IN ('active','retired')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  rewrapped_at timestamptz
);
CREATE INDEX tenant_data_keys_tenant ON tenant_data_keys(tenant_id);

ALTER TABLE secrets ADD COLUMN key_id uuid REFERENCES tenant_data_keys(id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_kms','tenant_data_keys'] LOOP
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
