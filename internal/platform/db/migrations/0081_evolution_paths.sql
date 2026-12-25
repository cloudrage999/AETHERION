-- Staged evolution paths (CAP-NEX-038, CAP-XPR-004).
CREATE TABLE evolution_paths (
  id                 uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id            text NOT NULL,
  name               text NOT NULL,
  from_state         text NOT NULL,
  to_state           text NOT NULL,
  finding_id         uuid REFERENCES mem_findings(id) ON DELETE SET NULL,
  service_id         uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  owner              text NOT NULL,
  status             text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','completed','abandoned')),
  outcome            text,
  current_stage      int NOT NULL DEFAULT 0,
  stages             jsonb NOT NULL,
  decided_by         text,
  decision_rationale text,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  completed_at       timestamptz
);

CREATE TABLE evolution_events (
  id        bigserial PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id   text NOT NULL,
  path_id   uuid NOT NULL REFERENCES evolution_paths(id) ON DELETE CASCADE,
  actor     text NOT NULL,
  action    text NOT NULL,
  stage     int NOT NULL,
  note      text NOT NULL DEFAULT '',
  at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX evolution_events_path ON evolution_events (path_id, id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['evolution_paths','evolution_events'] LOOP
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

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT USAGE, SELECT ON SEQUENCE evolution_events_id_seq TO aether_app;
  END IF;
END $$;
