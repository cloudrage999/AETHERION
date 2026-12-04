-- Disaster recovery plans, drills and recovery evidence (CAP-BDR-013/015).

CREATE TABLE dr_plans (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id             text NOT NULL,
  name                text NOT NULL,
  description         text NOT NULL DEFAULT '',
  policy_ids          uuid[] NOT NULL CHECK (cardinality(policy_ids) BETWEEN 1 AND 50),
  rpo_minutes         int NOT NULL CHECK (rpo_minutes BETWEEN 1 AND 525600),
  rto_minutes         int NOT NULL CHECK (rto_minutes BETWEEN 1 AND 43200),
  runbook_id          uuid REFERENCES runbooks(id) ON DELETE SET NULL,
  drill_interval_days int NOT NULL DEFAULT 90 CHECK (drill_interval_days BETWEEN 1 AND 366),
  owner_id            uuid REFERENCES users(id) ON DELETE SET NULL,
  created_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE dr_drills (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id          text NOT NULL,
  plan_id          uuid NOT NULL REFERENCES dr_plans(id) ON DELETE CASCADE,
  status           text NOT NULL CHECK (status IN ('running','passed','failed')),
  runbook_snapshot jsonb,
  results          jsonb,
  evidence_id      uuid REFERENCES evidence(id),
  started_by       text NOT NULL,
  started_at       timestamptz NOT NULL DEFAULT now(),
  finished_at      timestamptz
);
CREATE INDEX dr_drills_plan ON dr_drills(plan_id, started_at DESC);

CREATE TABLE dr_drill_items (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  drill_id             uuid NOT NULL REFERENCES dr_drills(id) ON DELETE CASCADE,
  policy_id            uuid NOT NULL,
  policy               text NOT NULL,
  backup_id            uuid REFERENCES backups(id) ON DELETE SET NULL,
  restore_id           uuid REFERENCES restore_runs(id) ON DELETE SET NULL,
  status               text NOT NULL CHECK (status IN ('running','succeeded','failed')),
  rpo_achieved_minutes double precision,
  rto_achieved_seconds double precision,
  rpo_met              boolean,
  rto_met              boolean,
  detail               text NOT NULL DEFAULT ''
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dr_plans','dr_drills','dr_drill_items']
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
