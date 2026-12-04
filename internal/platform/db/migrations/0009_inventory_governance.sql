-- Inventory governance (CAP-RES-002/003/006/008/009/011, CAP-NEX-017, CAP-SEC-029): ownership,
-- management mode, classification, location and desired state set by people; drift between desired
-- and observed state; retention of observation history by classification.
ALTER TABLE entities ADD COLUMN classification_source text NOT NULL DEFAULT 'observed' CHECK (classification_source IN ('observed','governed'));
ALTER TABLE entities ADD COLUMN region text NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN zone text NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN residency text NOT NULL DEFAULT '';
ALTER TABLE entities ADD COLUMN governed_at timestamptz;
ALTER TABLE entities ADD COLUMN governed_by text;
UPDATE entities SET classification = CASE WHEN classification IN ('sensitive','secret') THEN 'confidential' ELSE 'internal' END WHERE classification NOT IN ('public','internal','confidential','restricted');
ALTER TABLE entities ADD CONSTRAINT entities_classification_check CHECK (classification IN ('public','internal','confidential','restricted'));

CREATE TABLE retention_policies (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  classification  text NOT NULL CHECK (classification IN ('public','internal','confidential','restricted')),
  history_days    int NOT NULL CHECK (history_days BETWEEN 1 AND 3650),
  description     text NOT NULL DEFAULT '',
  last_applied_at timestamptz,
  last_pruned     int NOT NULL DEFAULT 0,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, classification)
);

DO $$
BEGIN
  ALTER TABLE retention_policies ENABLE ROW LEVEL SECURITY;
  ALTER TABLE retention_policies FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON retention_policies USING (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
    WITH CHECK (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON retention_policies TO aether_app;
  END IF;
END $$;

-- Drift remediation opens ordinary change requests with their own origin.
ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation'));
