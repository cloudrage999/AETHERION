-- Relationship-based authorization with OpenFGA (CAP-SEC-005): optional, per organization.
-- AETHERION keeps the store and model ids and a mirror of the grants it wrote; OpenFGA decides.
CREATE TABLE relationship_authz (
  tenant_id   uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  url         text NOT NULL,
  allow_http  boolean NOT NULL DEFAULT false,
  token_ref   text NOT NULL,
  mode        text NOT NULL CHECK (mode IN ('grant','restrict')),
  store_id    text NOT NULL,
  model_id    text NOT NULL,
  enabled     boolean NOT NULL DEFAULT true,
  updated_by  text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE relationship_grants (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  subject     text NOT NULL,
  relation    text NOT NULL,
  object      text NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, subject, relation, object)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['relationship_authz','relationship_grants']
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
