-- Code quality and security findings, suppressions, coverage and quality gates (CAP-CQS-*).

CREATE TABLE cq_scans (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  repo         text NOT NULL,
  commit_sha   text NOT NULL,
  run_id       uuid REFERENCES dl_runs(id) ON DELETE SET NULL,
  format       text NOT NULL,
  tool         text NOT NULL,
  tool_version text NOT NULL DEFAULT '',
  category     text NOT NULL,
  findings     int NOT NULL,
  new_findings int NOT NULL,
  baseline_id  uuid REFERENCES cq_scans(id) ON DELETE SET NULL,
  evidence_id  uuid REFERENCES evidence(id),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cq_scans_repo ON cq_scans(tenant_id, repo, tool, created_at DESC);
CREATE INDEX cq_scans_commit ON cq_scans(tenant_id, repo, commit_sha);

CREATE TABLE cq_findings (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  scan_id     uuid NOT NULL REFERENCES cq_scans(id) ON DELETE CASCADE,
  fingerprint text NOT NULL,
  rule_id     text NOT NULL,
  level       text NOT NULL,
  severity    text NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  message     text NOT NULL,
  file        text NOT NULL DEFAULT '',
  line        int,
  col         int,
  category    text NOT NULL,
  is_new      boolean NOT NULL,
  tool_suppressed boolean NOT NULL DEFAULT false,
  properties  jsonb
);
CREATE INDEX cq_findings_scan ON cq_findings(scan_id);

CREATE TABLE cq_suppressions (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  repo        text NOT NULL,
  fingerprint text,
  rule_id     text,
  path_prefix text NOT NULL DEFAULT '',
  reason      text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  expires_at  timestamptz,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  revoked_by  text,
  revoked_at  timestamptz,
  CHECK (fingerprint IS NOT NULL OR rule_id IS NOT NULL)
);

CREATE TABLE cq_coverage (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  repo        text NOT NULL,
  commit_sha  text NOT NULL,
  run_id      uuid REFERENCES dl_runs(id) ON DELETE SET NULL,
  format      text NOT NULL,
  covered     int NOT NULL,
  total       int NOT NULL,
  percent     numeric(5,2) NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cq_coverage_repo ON cq_coverage(tenant_id, repo, created_at DESC);

CREATE TABLE cq_gates (
  tenant_id          uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id            text NOT NULL,
  block_severity     text NOT NULL DEFAULT 'high' CHECK (block_severity IN ('critical','high','medium','low','none')),
  block_categories   text[] NOT NULL DEFAULT '{sast,secrets,sca,container,iac,runtime}',
  block_secrets      boolean NOT NULL DEFAULT true,
  max_new_findings   int NOT NULL DEFAULT -1,
  min_coverage       numeric(5,2),
  required_categories text[] NOT NULL DEFAULT '{}',
  updated_by         text NOT NULL,
  updated_at         timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['cq_scans','cq_findings','cq_suppressions','cq_coverage','cq_gates']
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
