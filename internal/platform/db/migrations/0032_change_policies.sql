-- Organization-defined change policies in Rego (CAP-SEC-003). They layer on the built-in rule
-- set and can only tighten a decision. Every save is compiled and tested first; the audit log
-- keeps each version's SHA-256.
CREATE TABLE change_policies (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  description text NOT NULL DEFAULT '',
  module      text NOT NULL,
  sha256      text NOT NULL,
  mode        text NOT NULL CHECK (mode IN ('enforce','audit')),
  enabled     boolean NOT NULL DEFAULT true,
  version     int NOT NULL DEFAULT 1,
  tests       jsonb NOT NULL DEFAULT '[]',
  updated_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT change_policies_name UNIQUE (tenant_id, name)
);

ALTER TABLE change_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE change_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON change_policies USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON change_policies TO aether_app;
  END IF;
END $$;
