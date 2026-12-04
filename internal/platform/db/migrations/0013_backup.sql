-- Database-aware backups, restore testing and RPO/RTO (CAP-BDR-001/005/006/008/009/010/011/012/016, DAT-006).
-- Backups are taken by the execution plane; artifacts are encrypted per tenant by the control
-- plane. A backup counts as verified only after an isolated restore matched its manifest.

CREATE TABLE backup_policies (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  name           text NOT NULL,
  connection_id  uuid NOT NULL REFERENCES connections(id),
  schemas        text[] NOT NULL,
  interval_hours int NOT NULL CHECK (interval_hours BETWEEN 1 AND 8760),
  retention_days int NOT NULL CHECK (retention_days BETWEEN 1 AND 3650),
  keep_last      int NOT NULL DEFAULT 3 CHECK (keep_last BETWEEN 1 AND 1000),
  verify         boolean NOT NULL DEFAULT true,
  rpo_minutes    int CHECK (rpo_minutes > 0),
  rto_minutes    int CHECK (rto_minutes > 0),
  enabled        boolean NOT NULL DEFAULT true,
  created_by     text NOT NULL,
  owner_id       uuid REFERENCES users(id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_run_at    timestamptz,
  next_run_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX backup_policies_name ON backup_policies(tenant_id, name);
CREATE INDEX backup_policies_due ON backup_policies(next_run_at) WHERE enabled;

CREATE TABLE backups (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  policy_id      uuid REFERENCES backup_policies(id) ON DELETE SET NULL,
  connection_id  uuid NOT NULL REFERENCES connections(id),
  schemas        text[] NOT NULL,
  trigger        text NOT NULL CHECK (trigger IN ('schedule','manual')),
  retention_days int NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
  verify         boolean NOT NULL DEFAULT true,
  status         text NOT NULL CHECK (status IN ('running','completed','verified','verification_failed','failed','expired')),
  consistency    text,
  manifest       jsonb,
  size_bytes     bigint,
  sha256         text,
  encryption     text NOT NULL DEFAULT 'aes-256-gcm',
  key_id         text NOT NULL DEFAULT 'tenant-derived:v1',
  run_id         uuid,
  error          text,
  requested_by   text NOT NULL,
  started_at     timestamptz NOT NULL DEFAULT now(),
  completed_at   timestamptz,
  verified_at    timestamptz,
  expires_at     timestamptz,
  evidence_id    uuid
);
CREATE INDEX backups_policy ON backups(policy_id, started_at DESC);
CREATE INDEX backups_expiry ON backups(expires_at) WHERE status <> 'expired';

CREATE TABLE restore_runs (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  backup_id      uuid NOT NULL REFERENCES backups(id),
  connection_id  uuid NOT NULL REFERENCES connections(id),
  purpose        text NOT NULL CHECK (purpose IN ('test','restore')),
  schema_map     jsonb NOT NULL,
  status         text NOT NULL CHECK (status IN ('running','succeeded','mismatch','failed')),
  comparison     jsonb,
  duration_ms    bigint,
  reason         text NOT NULL DEFAULT '',
  requested_by   text NOT NULL,
  run_id         uuid,
  error          text,
  started_at     timestamptz NOT NULL DEFAULT now(),
  finished_at    timestamptz,
  evidence_id    uuid
);
CREATE INDEX restore_runs_backup ON restore_runs(backup_id, started_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['backup_policies','backups','restore_runs']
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
