-- Change freezes: for a time, changes to some or all environments need an admin's or owner's
-- reasoned approval. A freeze is never deleted, so the record of who ended it stays.
CREATE TABLE change_freezes (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  reason       text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  environments text[] NOT NULL DEFAULT '{}',
  starts_at    timestamptz NOT NULL,
  ends_at      timestamptz NOT NULL,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  ended_at     timestamptz,
  ended_by     text,
  end_reason   text,
  CHECK (ends_at > starts_at)
);
CREATE INDEX change_freezes_open ON change_freezes(tenant_id, ends_at) WHERE ended_at IS NULL;
ALTER TABLE change_freezes ENABLE ROW LEVEL SECURITY;
ALTER TABLE change_freezes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON change_freezes USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON change_freezes TO aether_app;
  END IF;
END $$;
