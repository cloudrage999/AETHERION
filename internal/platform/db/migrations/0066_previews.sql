-- Ephemeral preview environments for pull and merge requests (CAP-DEV-012).
CREATE TABLE dl_preview_settings (
  pipeline_id  uuid PRIMARY KEY REFERENCES dl_pipelines(id) ON DELETE CASCADE,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  blueprint_id uuid NOT NULL REFERENCES blueprints(id),
  inputs       jsonb NOT NULL DEFAULT '{}',
  bindings     jsonb NOT NULL,
  ttl_hours    int NOT NULL CHECK (ttl_hours BETWEEN 1 AND 168),
  enabled      boolean NOT NULL DEFAULT true,
  owner_id     uuid NOT NULL REFERENCES users(id),
  updated_by   text NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE dl_previews (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  pipeline_id    uuid NOT NULL REFERENCES dl_pipelines(id) ON DELETE CASCADE,
  number         int NOT NULL,
  head_sha       text NOT NULL,
  branch         text NOT NULL DEFAULT '',
  author         text NOT NULL DEFAULT '',
  url            text NOT NULL DEFAULT '',
  environment_id uuid REFERENCES environments(id) ON DELETE SET NULL,
  status         text NOT NULL CHECK (status IN ('active','superseded','closed','failed')),
  detail         text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  closed_at      timestamptz
);
CREATE INDEX dl_previews_pr ON dl_previews (tenant_id, pipeline_id, number, created_at DESC);
CREATE UNIQUE INDEX dl_previews_one_active ON dl_previews (pipeline_id, number) WHERE status = 'active';

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dl_preview_settings','dl_previews']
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
