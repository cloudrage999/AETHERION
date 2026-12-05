-- Metrics, capacity, forecasts and their backtests (CAP-NEX-023..027, CAP-FIN-006/007/009).

CREATE TABLE mt_sources (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  name       text NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('prometheus','victoriametrics')),
  url        text NOT NULL,
  token_ref  text NOT NULL DEFAULT '',
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_pull_at timestamptz,
  last_error text NOT NULL DEFAULT '',
  UNIQUE (tenant_id, name)
);

CREATE TABLE mt_series (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  name            text NOT NULL,
  unit            text NOT NULL DEFAULT '',
  higher_is_worse boolean NOT NULL DEFAULT true,
  source_id       uuid REFERENCES mt_sources(id) ON DELETE SET NULL,
  query           text NOT NULL DEFAULT '',
  step_seconds    int NOT NULL DEFAULT 3600,
  service_id      uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  entity_id       uuid,
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE mt_samples (
  tenant_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  series_id uuid NOT NULL REFERENCES mt_series(id) ON DELETE CASCADE,
  ts        timestamptz NOT NULL,
  value     double precision NOT NULL,
  PRIMARY KEY (series_id, ts)
);

CREATE TABLE cap_items (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  name          text NOT NULL,
  series_id     uuid NOT NULL REFERENCES mt_series(id) ON DELETE CASCADE,
  limit_value   double precision NOT NULL CHECK (limit_value > 0),
  threshold_pct double precision NOT NULL DEFAULT 90 CHECK (threshold_pct > 0 AND threshold_pct <= 100),
  resource_id   uuid,
  monthly_cost  numeric(18,2),
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE or_forecasts (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  subject       text NOT NULL,
  model         text NOT NULL,
  model_version text NOT NULL,
  made_at       timestamptz NOT NULL DEFAULT now(),
  target_at     timestamptz NOT NULL,
  predicted     double precision NOT NULL,
  lower_bound   double precision NOT NULL,
  upper_bound   double precision NOT NULL,
  actual        double precision,
  evaluated_at  timestamptz,
  inside        boolean,
  abs_pct_error double precision
);
CREATE INDEX or_forecasts_due ON or_forecasts(tenant_id, target_at) WHERE evaluated_at IS NULL;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['mt_sources','mt_series','mt_samples','cap_items','or_forecasts']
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
