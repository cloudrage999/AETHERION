-- CPU profiles from Linux perf and folded stacks (CAP-INT-076).
CREATE TABLE cq_profiles (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  repo         text NOT NULL,
  commit_sha   text NOT NULL,
  run_id       uuid,
  name         text NOT NULL,
  format       text NOT NULL,
  event        text NOT NULL DEFAULT '',
  samples      bigint NOT NULL,
  summary      jsonb NOT NULL,
  baseline_id  uuid,
  changes      jsonb NOT NULL DEFAULT '[]',
  evidence_id  uuid,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cq_profiles_repo ON cq_profiles (tenant_id, repo, name, created_at DESC);
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['cq_profiles'] LOOP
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

