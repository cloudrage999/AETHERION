-- Cost and budgets (CAP-FIN-001/002/003/004/008/013, RES-010, RPF-007).
-- Actuals and estimates live in one table but are never summed together: every read groups
-- by kind. Amounts carry their currency; nothing is converted.

CREATE TABLE cost_imports (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  source       text NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('actual','estimate')),
  format       text NOT NULL CHECK (format IN ('json','csv')),
  accepted     int NOT NULL DEFAULT 0,
  updated      int NOT NULL DEFAULT 0,
  rejected     int NOT NULL DEFAULT 0,
  errors       jsonb NOT NULL DEFAULT '[]',
  imported_by  text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE cost_records (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  import_id       uuid NOT NULL REFERENCES cost_imports(id),
  source          text NOT NULL,
  external_key    text NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('actual','estimate')),
  period_start    timestamptz NOT NULL,
  period_end      timestamptz NOT NULL,
  granularity     text NOT NULL CHECK (granularity IN ('hour','day','month')),
  currency        char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  amount          numeric(18,6) NOT NULL CHECK (amount >= 0),
  confidence      text NOT NULL CHECK (confidence IN ('high','medium','low')),
  entity_id       uuid REFERENCES entities(id) ON DELETE SET NULL,
  resource_id     uuid REFERENCES resources(id) ON DELETE SET NULL,
  connection_id   uuid REFERENCES connections(id) ON DELETE SET NULL,
  environment_id  uuid REFERENCES environments(id) ON DELETE SET NULL,
  project_id      uuid REFERENCES projects(id) ON DELETE SET NULL,
  team            text NOT NULL DEFAULT '',
  product         text NOT NULL DEFAULT '',
  service         text NOT NULL DEFAULT '',
  attribution     text NOT NULL CHECK (attribution IN ('direct','entity','resource','environment','unattributed')),
  labels          jsonb NOT NULL DEFAULT '{}',
  imported_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (period_end > period_start),
  UNIQUE (tenant_id, source, kind, external_key)
);
CREATE INDEX cost_records_period ON cost_records(tenant_id, kind, period_start);
CREATE INDEX cost_records_project ON cost_records(project_id, period_start);

-- Rate card for estimates: monthly price of one provider operation's resource.
CREATE TABLE cost_rates (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  provider    text NOT NULL,
  operation   text NOT NULL,
  monthly     numeric(18,6) NOT NULL CHECK (monthly >= 0),
  currency    char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  source      text NOT NULL DEFAULT 'manual',
  updated_by  text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, provider, operation)
);

CREATE TABLE budgets (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  scope_kind  text NOT NULL CHECK (scope_kind IN ('org','project','environment','team','connection')),
  scope_id    text NOT NULL DEFAULT '',
  parent_id   uuid REFERENCES budgets(id),
  amount      numeric(18,2) NOT NULL CHECK (amount > 0),
  currency    char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  period      text NOT NULL CHECK (period IN ('monthly','quarterly','yearly')),
  thresholds  int[] NOT NULL DEFAULT '{50,80,100}',
  enforce     boolean NOT NULL DEFAULT false,
  created_by  text NOT NULL,
  owner_id    uuid REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  archived_at timestamptz
);
CREATE UNIQUE INDEX budgets_name ON budgets(tenant_id, name) WHERE archived_at IS NULL;

CREATE TABLE budget_alerts (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  budget_id   uuid NOT NULL REFERENCES budgets(id),
  period_key  text NOT NULL,
  threshold   int NOT NULL,
  spent       numeric(18,6) NOT NULL,
  amount      numeric(18,2) NOT NULL,
  fired_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (budget_id, period_key, threshold)
);

CREATE TABLE cost_recommendations (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  kind          text NOT NULL,
  subject       text NOT NULL,
  title         text NOT NULL,
  evidence      jsonb NOT NULL,
  impact        numeric(18,2) NOT NULL DEFAULT 0,
  currency      text NOT NULL DEFAULT '',
  risk          text NOT NULL CHECK (risk IN ('low','medium','high')),
  change_cost   text NOT NULL CHECK (change_cost IN ('low','medium','high')),
  rollback      text NOT NULL,
  action        jsonb NOT NULL DEFAULT '{}',
  status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','dismissed','resolved')),
  decided_by    text,
  decided_at    timestamptz,
  decision_note text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX cost_recommendations_live ON cost_recommendations(tenant_id, kind, subject) WHERE status IN ('open','accepted');

-- Cost attribution fields on resources (RES-010).
ALTER TABLE resources ADD COLUMN cost_center text NOT NULL DEFAULT '';
ALTER TABLE resources ADD COLUMN chargeback_code text NOT NULL DEFAULT '';
ALTER TABLE resources ADD COLUMN monthly_cost numeric(18,2);
ALTER TABLE resources ADD COLUMN cost_currency text NOT NULL DEFAULT '';

-- Environments remember their provisioning estimate (never mixed with actuals).
ALTER TABLE environments ADD COLUMN estimated_monthly numeric(18,2);
ALTER TABLE environments ADD COLUMN estimate_currency text NOT NULL DEFAULT '';
ALTER TABLE environments ADD COLUMN estimate jsonb;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['cost_imports','cost_records','cost_rates','budgets','budget_alerts','cost_recommendations']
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
