-- Developer portal (CAP-DEV-001/014/015/016/018/019, DAT-011, XPR-007): an API catalog of
-- versioned OpenAPI documents with breaking-change detection and contract checks of recorded
-- interactions, and commits with issue keys for task-to-code traceability.

CREATE TABLE dp_apis (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  name        text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  title       text NOT NULL DEFAULT '',
  service_id  uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  description text NOT NULL DEFAULT '',
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE dp_api_versions (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  api_id          uuid NOT NULL REFERENCES dp_apis(id) ON DELETE CASCADE,
  version         text NOT NULL,
  openapi         text NOT NULL,
  document        jsonb NOT NULL,
  document_sha256 text NOT NULL,
  operations      int NOT NULL,
  changes         jsonb NOT NULL DEFAULT '{}',
  breaking        int NOT NULL DEFAULT 0,
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (api_id, version)
);
CREATE INDEX dp_api_versions_latest ON dp_api_versions(api_id, created_at DESC);

CREATE TABLE dp_contract_runs (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  api_id      uuid NOT NULL REFERENCES dp_apis(id) ON DELETE CASCADE,
  version_id  uuid NOT NULL REFERENCES dp_api_versions(id) ON DELETE CASCADE,
  commit_sha  text NOT NULL DEFAULT '',
  total       int NOT NULL,
  passed      int NOT NULL,
  failed      int NOT NULL,
  results     jsonb NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX dp_contract_runs_api ON dp_contract_runs(api_id, created_at DESC);

CREATE TABLE dp_commits (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  repo         text NOT NULL,
  sha          text NOT NULL CHECK (sha ~ '^[0-9a-f]{7,64}$'),
  message      text NOT NULL,
  author       text NOT NULL DEFAULT '',
  committed_at timestamptz,
  issue_keys   text[] NOT NULL DEFAULT '{}',
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, repo, sha)
);
CREATE INDEX dp_commits_issues ON dp_commits USING gin (issue_keys);
CREATE INDEX dp_commits_sha ON dp_commits(tenant_id, sha);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dp_apis','dp_api_versions','dp_contract_runs','dp_commits']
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
