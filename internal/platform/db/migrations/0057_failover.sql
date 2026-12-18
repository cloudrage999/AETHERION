-- Failover and failback workflows (CAP-BDR-014) and failover rehearsal with RTO/RPO validation
-- (CAP-NEX-030). A plan is an ordered list of steps for each direction; each automated step runs as
-- an ordinary change request (origin 'failover') through planning, policy, approval, execution and
-- independent verification. Manual steps wait for a named person to confirm them.
ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover'));

CREATE TABLE failover_plans (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  cell_id          text NOT NULL,
  name             text NOT NULL,
  description      text NOT NULL DEFAULT '',
  environment      text NOT NULL,
  rto_target_s     integer NOT NULL CHECK (rto_target_s > 0),
  rpo_target_bytes bigint CHECK (rpo_target_bytes >= 0),
  failover_steps   jsonb NOT NULL,
  failback_steps   jsonb NOT NULL DEFAULT '[]',
  created_by       text NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE failover_runs (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  plan_id      uuid NOT NULL REFERENCES failover_plans(id),
  direction    text NOT NULL CHECK (direction IN ('failover','failback')),
  rehearsal    boolean NOT NULL DEFAULT false,
  status       text NOT NULL CHECK (status IN ('running','waiting_confirmation','succeeded','failed','aborted')),
  current_step integer NOT NULL DEFAULT 0,
  steps        jsonb NOT NULL,
  result       jsonb,
  error        text,
  evidence_id  uuid,
  started_by   text NOT NULL,
  requested_by uuid,
  started_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
-- One run at a time per plan: two concurrent failovers of the same system are never safe.
CREATE UNIQUE INDEX failover_runs_one_active ON failover_runs (plan_id) WHERE status IN ('running','waiting_confirmation');
CREATE INDEX failover_runs_recent ON failover_runs (tenant_id, plan_id, started_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['failover_plans','failover_runs'] LOOP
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
