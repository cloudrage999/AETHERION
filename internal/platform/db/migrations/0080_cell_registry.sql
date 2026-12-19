-- Tenant placement registry (CAP-TEN-016): cells carry residency tags, capacity, status and
-- the database they live in; organizations may require residency; placements keep history.
ALTER TABLE cells ADD COLUMN residency text[] NOT NULL DEFAULT '{}';
ALTER TABLE cells ADD COLUMN capacity int NOT NULL DEFAULT 0;
ALTER TABLE cells ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','draining','closed'));
ALTER TABLE cells ADD COLUMN database text NOT NULL DEFAULT 'local';
ALTER TABLE cells ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE organizations ADD COLUMN residency_required text[] NOT NULL DEFAULT '{}';

CREATE TABLE cell_placement_history (
  id         bigserial PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  from_cell  text,
  to_cell    text NOT NULL REFERENCES cells(id),
  actor      text NOT NULL,
  reason     text NOT NULL,
  rows_moved bigint,
  at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cell_placement_history_tenant ON cell_placement_history (tenant_id, at);
INSERT INTO cell_placement_history (tenant_id, from_cell, to_cell, actor, reason, at)
  SELECT tenant_id, NULL, cell_id, 'system', 'initial placement', placed_at FROM cell_placements;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON cell_placement_history TO aether_app;
    GRANT USAGE, SELECT ON SEQUENCE cell_placement_history_id_seq TO aether_app;
  END IF;
END $$;
