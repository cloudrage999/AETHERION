-- Kernel reliability: dead letters and replay (KRN-009), workflow definition versions
-- (KRN-013), sagas with compensation (KRN-012), cancellation semantics (CHG-009) and a
-- tamper-evident change ledger (CHG-008).

ALTER TABLE jobs ADD COLUMN definition_version int NOT NULL DEFAULT 1;
ALTER TABLE jobs ADD COLUMN replay_of uuid REFERENCES jobs(id) ON DELETE SET NULL;
ALTER TABLE jobs ADD COLUMN replayed_at timestamptz;
ALTER TABLE jobs ADD COLUMN replayed_by text;
ALTER TABLE jobs ADD COLUMN replay_reason text;
ALTER TABLE jobs ADD COLUMN error_code text;
CREATE INDEX jobs_dead ON jobs(tenant_id, finished_at DESC) WHERE status = 'failed';
CREATE INDEX jobs_tenant_queued ON jobs(tenant_id) WHERE status = 'queued';

ALTER TABLE workflow_runs DROP CONSTRAINT IF EXISTS workflow_runs_status_check;
ALTER TABLE workflow_runs ADD CONSTRAINT workflow_runs_status_check
  CHECK (status IN ('running','succeeded','failed','cancelled','compensating','compensated','compensation_failed'));

CREATE TABLE saga_steps (
  id                 uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL,
  cell_id            text NOT NULL,
  run_id             uuid NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
  seq                int NOT NULL,
  name               text NOT NULL,
  compensable        boolean NOT NULL,
  compensation_pool  text,
  compensation_kind  text,
  compensation_input jsonb,
  status             text NOT NULL DEFAULT 'done'
                     CHECK (status IN ('done','compensating','compensated','compensation_failed','not_compensable')),
  compensation_job   uuid,
  created_at         timestamptz NOT NULL DEFAULT now(),
  compensated_at     timestamptz,
  UNIQUE (run_id, seq),
  CHECK (NOT compensable OR (compensation_kind IS NOT NULL AND compensation_pool IS NOT NULL))
);

ALTER TABLE change_requests ADD COLUMN cancel_requested_at timestamptz;
ALTER TABLE change_requests ADD COLUMN cancel_requested_by text;

-- Change ledger: every status transition is chained per tenant.
ALTER TABLE change_events ADD COLUMN seq bigint;
ALTER TABLE change_events ADD COLUMN prev_hash text;
ALTER TABLE change_events ADD COLUMN hash text;
CREATE UNIQUE INDEX change_events_seq ON change_events(tenant_id, seq);

CREATE OR REPLACE FUNCTION change_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.hash IS NULL AND NEW.hash IS NOT NULL
     AND OLD.change_id = NEW.change_id AND OLD.from_status = NEW.from_status AND OLD.to_status = NEW.to_status
     AND OLD.actor = NEW.actor AND OLD.note = NEW.note AND OLD.at = NEW.at THEN
    RETURN NEW; -- one-time backfill of the chain for rows written before the ledger existed
  END IF;
  RAISE EXCEPTION 'change_events is append-only';
END $$;
CREATE TRIGGER change_events_immutable BEFORE UPDATE OR DELETE ON change_events
  FOR EACH ROW WHEN (pg_trigger_depth() = 0) EXECUTE FUNCTION change_events_append_only();

DO $$
BEGIN
  ALTER TABLE saga_steps ENABLE ROW LEVEL SECURITY;
  ALTER TABLE saga_steps FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON saga_steps USING (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
    WITH CHECK (
      current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON saga_steps TO aether_app;
  END IF;
END $$;
