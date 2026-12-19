-- Dataset management (CAP-AIC-010): named datasets over a table or a file tree, with
-- versions that fingerprint the content at a point in time.
CREATE TABLE datasets (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  name           text NOT NULL,
  description    text NOT NULL DEFAULT '',
  owner          text NOT NULL,
  connection_id  uuid NOT NULL REFERENCES connections(id),
  source_kind    text NOT NULL CHECK (source_kind IN ('table','files')),
  source         jsonb NOT NULL,
  classification text NOT NULL CHECK (classification IN ('public','internal','confidential','restricted')),
  contains_pii   bool NOT NULL DEFAULT false,
  license        text NOT NULL DEFAULT '',
  retention_days int,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE dataset_versions (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  dataset_id     uuid NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
  version        int NOT NULL,
  status         text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','failed')),
  note           text NOT NULL DEFAULT '',
  digest         text,
  rows           bigint,
  bytes          bigint,
  files          int,
  manifest       jsonb,
  unchanged_from int,
  evidence_id    uuid REFERENCES evidence(id),
  error          text,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  finished_at    timestamptz,
  UNIQUE (dataset_id, version)
);
CREATE UNIQUE INDEX dataset_versions_one_pending ON dataset_versions (dataset_id) WHERE status = 'pending';

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['datasets','dataset_versions'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aether_app', t);
    END IF;
  END LOOP;
END $$;
