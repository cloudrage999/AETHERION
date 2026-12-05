-- Data explorer: connection profiles, schema and health snapshots, column classifications and
-- a guarded query log. User SQL never runs in the control plane: each query is a job that the
-- worker runs against the target, read-only unless a second person approved a write.
CREATE TABLE dx_profiles (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL,
  cell_id         text NOT NULL,
  connection_id   uuid NOT NULL REFERENCES connections(id),
  name            text NOT NULL,
  database        text NOT NULL DEFAULT '',
  allow_write     boolean NOT NULL DEFAULT false,
  max_rows        int NOT NULL DEFAULT 1000 CHECK (max_rows BETWEEN 1 AND 10000),
  timeout_seconds int NOT NULL DEFAULT 30 CHECK (timeout_seconds BETWEEN 1 AND 300),
  description     text NOT NULL DEFAULT '',
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE dx_snapshots (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  profile_id   uuid NOT NULL REFERENCES dx_profiles(id),
  kind         text NOT NULL CHECK (kind IN ('schema','health')),
  status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','succeeded','failed')),
  report       jsonb,
  error        text,
  job_id       uuid,
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE INDEX dx_snapshots_profile ON dx_snapshots(tenant_id, profile_id, kind, created_at DESC);

CREATE TABLE dx_classifications (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  profile_id  uuid NOT NULL REFERENCES dx_profiles(id),
  schema_name text NOT NULL,
  table_name  text NOT NULL,
  column_name text NOT NULL,
  class       text NOT NULL,
  source      text NOT NULL CHECK (source IN ('auto','manual')),
  set_by      text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (profile_id, schema_name, table_name, column_name)
);

CREATE TABLE dx_queries (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  profile_id    uuid NOT NULL REFERENCES dx_profiles(id),
  sql           text NOT NULL,
  sql_sha256    text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('read','write','ddl')),
  statement     text NOT NULL,
  destructive   boolean NOT NULL DEFAULT false,
  warnings      text[] NOT NULL DEFAULT '{}',
  do_explain    boolean NOT NULL DEFAULT false,
  do_analyze    boolean NOT NULL DEFAULT false,
  source        text NOT NULL DEFAULT 'editor',
  status        text NOT NULL CHECK (status IN ('pending_approval','queued','succeeded','failed','rejected','cancelled')),
  reason        text NOT NULL DEFAULT '',
  requested_by  text NOT NULL,
  approved_by   text,
  decided_at    timestamptz,
  decision_note text NOT NULL DEFAULT '',
  masked        text[] NOT NULL DEFAULT '{}',
  mask_computed boolean NOT NULL DEFAULT false,
  unmasked      boolean NOT NULL DEFAULT false,
  result        jsonb,
  row_count     bigint,
  duration_ms   double precision,
  error         text,
  job_id        uuid,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz
);
CREATE INDEX dx_queries_profile ON dx_queries(tenant_id, profile_id, created_at DESC);
CREATE INDEX dx_queries_status ON dx_queries(tenant_id, status);

CREATE TABLE dx_saved (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  profile_id  uuid NOT NULL REFERENCES dx_profiles(id),
  name        text NOT NULL,
  sql         text NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (profile_id, name)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['dx_profiles','dx_snapshots','dx_classifications','dx_queries','dx_saved']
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
