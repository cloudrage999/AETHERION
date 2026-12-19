-- Change rehearsal on a throwaway copy of an environment (CAP-NEX-012).
ALTER TABLE environments DROP CONSTRAINT environments_purpose_check;
ALTER TABLE environments ADD CONSTRAINT environments_purpose_check CHECK (purpose IN ('standard','blueprint_test','rehearsal'));

CREATE TABLE environment_rehearsals (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  environment_id uuid NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  copy_id        uuid REFERENCES environments(id) ON DELETE SET NULL,
  status         text NOT NULL DEFAULT 'running' CHECK (status IN ('running','passed','failed')),
  stage          text NOT NULL DEFAULT 'installing' CHECK (stage IN ('installing','upgrading','tearing_down','done')),
  request        jsonb NOT NULL,
  plan           jsonb,
  installed      bool,
  upgraded       bool,
  torn_down      bool,
  error          text,
  evidence_id    uuid REFERENCES evidence(id),
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  finished_at    timestamptz
);
CREATE INDEX environment_rehearsals_env ON environment_rehearsals (environment_id, created_at DESC);
CREATE UNIQUE INDEX environment_rehearsals_copy ON environment_rehearsals (copy_id);

ALTER TABLE environment_rehearsals ENABLE ROW LEVEL SECURITY;
ALTER TABLE environment_rehearsals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON environment_rehearsals USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON environment_rehearsals TO aether_app;
  END IF;
END $$;
