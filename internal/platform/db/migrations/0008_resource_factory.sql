-- Phase 4 (sixth slice): resource and product factory foundations (CAP-RPF-001..004, 009, 012, 013).
-- A resource is a connection onboarded with an explicit owner and rights record. Projects may use
-- a resource for environments only through an approved, active allocation.
CREATE TABLE resources (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  connection_id   uuid NOT NULL REFERENCES connections(id),
  name            text NOT NULL,
  kind            text NOT NULL DEFAULT 'infrastructure' CHECK (kind IN ('infrastructure','data','platform','service')),
  owner_party     text NOT NULL,
  owner_contact   text NOT NULL DEFAULT '',
  description     text NOT NULL DEFAULT '',
  rights          jsonb NOT NULL DEFAULT '{}',
  max_allocations int CHECK (max_allocations > 0),
  status          text NOT NULL DEFAULT 'available' CHECK (status IN ('available','reclaiming','retired')),
  retired_reason  text,
  created_by      uuid REFERENCES users(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX resources_connection ON resources(connection_id) WHERE status <> 'retired';
CREATE UNIQUE INDEX resources_name ON resources(tenant_id, name) WHERE status <> 'retired';

CREATE TABLE resource_allocations (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  resource_id   uuid NOT NULL REFERENCES resources(id),
  project_id    uuid NOT NULL REFERENCES projects(id),
  purpose       text NOT NULL,
  status        text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested','active','rejected','reclaiming','reclaimed')),
  requested_by  uuid REFERENCES users(id),
  decided_by    uuid REFERENCES users(id),
  decision_note text,
  expires_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  decided_at    timestamptz,
  ended_at      timestamptz
);
CREATE UNIQUE INDEX resource_allocations_open ON resource_allocations(resource_id, project_id) WHERE status IN ('requested','active','reclaiming');

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['resources','resource_allocations']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON resources, resource_allocations TO aether_app;
  END IF;
END $$;
