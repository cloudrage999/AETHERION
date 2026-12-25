-- Intent-to-execution compiler and natural-language front end (CAP-NEX-016, CAP-AIF-011).
CREATE TABLE intents (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  document    jsonb NOT NULL,
  plan        jsonb NOT NULL,
  digest      text NOT NULL,
  source_text text,
  status      text NOT NULL DEFAULT 'compiled' CHECK (status IN ('compiled','running','succeeded','failed')),
  exec        jsonb,
  executed_by text,
  evidence_id uuid,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  started_at  timestamptz,
  finished_at timestamptz
);
CREATE INDEX intents_tenant ON intents (tenant_id, created_at DESC);
CREATE TABLE intent_steps (
  intent_id   uuid NOT NULL REFERENCES intents(id) ON DELETE CASCADE,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  step_id     text NOT NULL,
  kind        text NOT NULL,
  status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','succeeded','failed','skipped')),
  target_kind text,
  target_id   uuid,
  outputs     jsonb,
  error       text,
  started_at  timestamptz,
  finished_at timestamptz,
  PRIMARY KEY (intent_id, step_id)
);
CREATE INDEX intent_steps_target ON intent_steps (target_kind, target_id) WHERE status = 'running';
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['intents','intent_steps'] LOOP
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

