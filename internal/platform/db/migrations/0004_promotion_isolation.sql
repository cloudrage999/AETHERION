-- Phase 4 (second slice): environment promotion rules, production-data isolation and orphan tracking
-- (CAP-ENV-013 guard, CAP-ENV-014, CAP-ENV-015).

-- A connection's tier says whether it reaches production systems/data. Lower environments may not
-- bind production-tier connections (no production data or credentials in dev/test by default).
ALTER TABLE connections ADD COLUMN tier text NOT NULL DEFAULT 'unspecified'
  CHECK (tier IN ('unspecified','production','non_production'));

-- Promotion is deny-by-default: an environment of type from_type may be promoted to to_type only
-- when a rule allows it. The promoted environment pins the same signed blueprint version.
CREATE TABLE promotion_rules (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id             text NOT NULL,
  from_type           text NOT NULL,
  to_type             text NOT NULL,
  min_ready_minutes   int NOT NULL DEFAULT 0 CHECK (min_ready_minutes >= 0),
  require_same_inputs boolean NOT NULL DEFAULT false,
  description         text NOT NULL DEFAULT '',
  created_by          uuid REFERENCES users(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, from_type, to_type),
  CHECK (from_type <> to_type)
);

ALTER TABLE environments ADD COLUMN promoted_from uuid REFERENCES environments(id) ON DELETE SET NULL;
ALTER TABLE environments ADD COLUMN ready_at timestamptz;

DO $$
BEGIN
  ALTER TABLE promotion_rules ENABLE ROW LEVEL SECURITY;
  ALTER TABLE promotion_rules FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON promotion_rules USING (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
    WITH CHECK (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON promotion_rules TO aether_app;
  END IF;
END $$;
