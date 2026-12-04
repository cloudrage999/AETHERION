-- Table-data migrations (CAP-MIG-001..008/010/012..017/019, CAP-DAT-007).
-- Plans, mappings, waves, runs and chunks live in the control plane; the execution plane
-- copies one deterministic key range per job. Every chunk records its checksums.

CREATE TABLE migrations (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  source_connection_id uuid NOT NULL REFERENCES connections(id),
  target_connection_id uuid NOT NULL REFERENCES connections(id),
  source_schema        text NOT NULL,
  target_schema        text NOT NULL,
  mode                 text NOT NULL,
  status               text NOT NULL CHECK (status IN ('draft','assessing','assessed','cutover_pending','cut_over','rolled_back','decommission_pending','decommissioned','failed')),
  chunk_rows           int NOT NULL DEFAULT 10000 CHECK (chunk_rows BETWEEN 10 AND 1000000),
  max_parallel         int NOT NULL DEFAULT 4 CHECK (max_parallel BETWEEN 1 AND 32),
  rows_per_second      int NOT NULL DEFAULT 0 CHECK (rows_per_second >= 0),
  target_chunk_ms      int NOT NULL DEFAULT 5000 CHECK (target_chunk_ms > 0),
  assessment           jsonb,
  assessed_at          timestamptz,
  assess_error         text,
  owner_id             uuid REFERENCES users(id),
  created_by           text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  cutover_at           timestamptz,
  rolled_back_at       timestamptz,
  decommissioned_at    timestamptz,
  evidence_id          uuid
);
CREATE UNIQUE INDEX migrations_name ON migrations(tenant_id, name);

CREATE TABLE migration_mappings (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  migration_id uuid NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
  version      int NOT NULL,
  spec         jsonb NOT NULL,
  digest       text NOT NULL,
  warnings     jsonb NOT NULL DEFAULT '[]',
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  approved_by  text,
  approved_at  timestamptz,
  UNIQUE (migration_id, version)
);

CREATE TABLE migration_waves (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  migration_id uuid NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
  position     int NOT NULL,
  name         text NOT NULL,
  tables       text[] NOT NULL,
  owner_id     uuid REFERENCES users(id),
  window_start timestamptz,
  window_end   timestamptz,
  acceptance   jsonb NOT NULL,
  status       text NOT NULL CHECK (status IN ('planned','running','paused','validating','accepted','rejected','failed')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (migration_id, name)
);

CREATE TABLE migration_runs (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  migration_id    uuid NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
  wave_id         uuid REFERENCES migration_waves(id) ON DELETE CASCADE,
  kind            text NOT NULL CHECK (kind IN ('dry_run','copy','redrive','final_check','rollback')),
  mapping_version int NOT NULL,
  status          text NOT NULL CHECK (status IN ('planning','running','paused','validating','succeeded','failed')),
  parallel        int NOT NULL,
  sample          int NOT NULL DEFAULT 0,
  quiesced        boolean NOT NULL DEFAULT false,
  workflow_run_id uuid,
  adjustments     jsonb NOT NULL DEFAULT '[]',
  validation      jsonb,
  accepted        boolean,
  summary         jsonb,
  error           text,
  started_by      text NOT NULL,
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  evidence_id     uuid
);
CREATE INDEX migration_runs_mig ON migration_runs(migration_id, started_at DESC);

CREATE TABLE migration_chunks (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  run_id       uuid NOT NULL REFERENCES migration_runs(id) ON DELETE CASCADE,
  table_name   text NOT NULL,
  seq          int NOT NULL,
  level        int NOT NULL DEFAULT 0,
  lo           bigint,
  hi           bigint,
  status       text NOT NULL CHECK (status IN ('pending','queued','succeeded','failed')),
  attempts     int NOT NULL DEFAULT 0,
  rows         bigint,
  rejected     bigint,
  source_sha   text,
  accepted_sha text,
  target_sha   text,
  source_ms    bigint,
  target_ms    bigint,
  throttled_ms bigint,
  error        text,
  rejects_sample jsonb,
  job_id       uuid,
  finished_at  timestamptz,
  UNIQUE (run_id, table_name, seq)
);
CREATE INDEX migration_chunks_pending ON migration_chunks(run_id, status);

CREATE TABLE migration_rejects (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  migration_id uuid NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
  run_id       uuid NOT NULL REFERENCES migration_runs(id) ON DELETE CASCADE,
  chunk_id     uuid NOT NULL REFERENCES migration_chunks(id) ON DELETE CASCADE,
  table_name   text NOT NULL,
  row_key      text NOT NULL,
  reason       text NOT NULL,
  row_data     text NOT NULL,
  status       text NOT NULL CHECK (status IN ('open','resolved')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  resolved_at  timestamptz,
  resolved_by_run uuid
);
CREATE INDEX migration_rejects_open ON migration_rejects(migration_id, table_name) WHERE status='open';

CREATE TABLE migration_approvals (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  migration_id uuid NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
  kind         text NOT NULL CHECK (kind IN ('cutover','decommission')),
  run_id       uuid REFERENCES migration_runs(id),
  status       text NOT NULL CHECK (status IN ('pending','approved','rejected')),
  reason       text NOT NULL,
  requested_by text NOT NULL,
  decided_by   text,
  decided_at   timestamptz,
  note         text,
  created_at   timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['migrations','migration_mappings','migration_waves','migration_runs','migration_chunks','migration_rejects','migration_approvals']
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
