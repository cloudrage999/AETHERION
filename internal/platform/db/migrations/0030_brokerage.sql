-- Resource brokerage: an internal catalog of offerings with comparable facts (price and its
-- provenance, capacity, SLA and measured performance, residency and security, reliability and
-- quotas, contract and exit terms), and acquisition requests that say truthfully who does what.
CREATE TABLE brk_offerings (
  id                     uuid PRIMARY KEY,
  tenant_id              uuid NOT NULL,
  cell_id                text NOT NULL,
  name                   text NOT NULL,
  category               text NOT NULL CHECK (category IN ('compute','bare_metal','gpu','kubernetes','database','storage','backup','networking','model','inference')),
  provider_name          text NOT NULL,
  source                 text NOT NULL CHECK (source IN ('internal','provider_api','customer_account','contract')),
  resource_id            uuid,
  regions                text[] NOT NULL DEFAULT '{}',
  unit                   text NOT NULL CHECK (unit IN ('hour','month','gb_month','mtok','unit')),
  price                  numeric NOT NULL DEFAULT 0,
  currency               text NOT NULL DEFAULT 'EUR',
  billing_model          text NOT NULL CHECK (billing_model IN ('on_demand','reserved','committed','spot','flat','free','internal_chargeback')),
  commitment_months      int NOT NULL DEFAULT 0,
  price_source           text NOT NULL CHECK (price_source IN ('manual','imported','contract','internal')),
  price_as_of            timestamptz NOT NULL DEFAULT now(),
  source_url             text NOT NULL DEFAULT '',
  capacity_available     numeric,
  availability           text NOT NULL DEFAULT 'available' CHECK (availability IN ('available','limited','waitlist','unavailable')),
  sla_percent            numeric,
  benchmark_name         text NOT NULL DEFAULT '',
  benchmark_score        numeric,
  latency_ms             numeric,
  residency              text[] NOT NULL DEFAULT '{}',
  certifications         text[] NOT NULL DEFAULT '{}',
  encryption_at_rest     boolean NOT NULL DEFAULT false,
  customer_managed_keys  boolean NOT NULL DEFAULT false,
  dedicated              boolean NOT NULL DEFAULT false,
  uptime_90d             numeric,
  incidents_90d          int,
  quotas                 jsonb NOT NULL DEFAULT '{}',
  min_term_months        int NOT NULL DEFAULT 0,
  termination_notice_days int NOT NULL DEFAULT 0,
  egress_per_gb          numeric NOT NULL DEFAULT 0,
  export_formats         text[] NOT NULL DEFAULT '{}',
  open_standards         boolean NOT NULL DEFAULT false,
  restrictions           text NOT NULL DEFAULT '',
  status                 text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
  created_by             text NOT NULL,
  created_at             timestamptz NOT NULL DEFAULT now(),
  updated_at             timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE brk_settings (
  tenant_id            uuid PRIMARY KEY,
  cell_id              text NOT NULL,
  second_approval_over numeric NOT NULL DEFAULT 1000,
  stale_price_days     int NOT NULL DEFAULT 30,
  updated_by           text NOT NULL,
  updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE brk_requests (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL,
  cell_id             text NOT NULL,
  offering_id         uuid NOT NULL REFERENCES brk_offerings(id),
  project_id          uuid,
  quantity            numeric NOT NULL,
  justification       text NOT NULL,
  method              text NOT NULL CHECK (method IN ('internal_allocation','customer_account','contract')),
  status              text NOT NULL CHECK (status IN ('allocation_requested','submitted','approved','awaiting_fulfilment','ordered','fulfilled','rejected','cancelled')),
  estimated_monthly   numeric NOT NULL DEFAULT 0,
  currency            text NOT NULL,
  required_approvals  int NOT NULL DEFAULT 1,
  allocation_id       uuid,
  account_reference   text NOT NULL DEFAULT '',
  po_number           text NOT NULL DEFAULT '',
  vendor_reference    text NOT NULL DEFAULT '',
  external_reference  text NOT NULL DEFAULT '',
  resource_id         uuid,
  evidence            text NOT NULL DEFAULT '',
  requested_by        text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE brk_approvals (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  request_id  uuid NOT NULL REFERENCES brk_requests(id) ON DELETE CASCADE,
  approver    text NOT NULL,
  decision    text NOT NULL CHECK (decision IN ('approve','reject')),
  note        text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (request_id, approver)
);

CREATE TABLE brk_history (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  request_id  uuid NOT NULL REFERENCES brk_requests(id) ON DELETE CASCADE,
  actor       text NOT NULL,
  from_status text NOT NULL,
  to_status   text NOT NULL,
  note        text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['brk_offerings','brk_settings','brk_requests','brk_approvals','brk_history']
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
