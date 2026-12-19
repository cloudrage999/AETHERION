-- Idea to architecture (CAP-S2P-001..004): ideas, discovered requirements, specifications.
CREATE TABLE product_ideas (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  title       text NOT NULL,
  problem     text NOT NULL,
  audience    text NOT NULL,
  value       text NOT NULL DEFAULT '',
  constraints jsonb NOT NULL DEFAULT '{}',
  answers     jsonb NOT NULL DEFAULT '{}',
  status      text NOT NULL DEFAULT 'intake' CHECK (status IN ('intake','discovering','specified','accepted')),
  service_id  uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  decision    jsonb,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE product_requirements (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  idea_id    uuid NOT NULL REFERENCES product_ideas(id) ON DELETE CASCADE,
  key        text NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('functional','non_functional','constraint')),
  priority   text NOT NULL CHECK (priority IN ('must','should','could')),
  text       text NOT NULL,
  source     text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (idea_id, key)
);

CREATE TABLE product_specs (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  idea_id     uuid NOT NULL REFERENCES product_ideas(id) ON DELETE CASCADE,
  version     int NOT NULL,
  document    jsonb NOT NULL,
  markdown    text NOT NULL,
  digest      text NOT NULL,
  status      text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','approved','superseded')),
  created_by  text NOT NULL,
  approved_by text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  approved_at timestamptz,
  UNIQUE (idea_id, version)
);

DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['product_ideas','product_requirements','product_specs'] LOOP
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
