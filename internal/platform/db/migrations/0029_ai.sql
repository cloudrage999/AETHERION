-- AI gateway and agent controls: model endpoints, a versioned model registry with aliases,
-- organization AI policy, request traces with cost, agents bound to service accounts, a tool
-- registry and per-call tool authorization.
CREATE TABLE ai_endpoints (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  provider             text NOT NULL CHECK (provider IN ('openai','anthropic','google','vllm','ollama','openai_compatible')),
  base_url             text NOT NULL,
  secret_ref           text,
  deployment_kind      text NOT NULL CHECK (deployment_kind IN ('external_api','customer_hosted')),
  region               text NOT NULL DEFAULT '',
  max_classification   text NOT NULL CHECK (max_classification IN ('public','internal','confidential','restricted')),
  enabled              boolean NOT NULL DEFAULT true,
  consecutive_failures int NOT NULL DEFAULT 0,
  open_until           timestamptz,
  last_check_at        timestamptz,
  last_check_ok        boolean,
  last_error           text,
  created_by           text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE ai_models (
  id                 uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL,
  cell_id            text NOT NULL,
  name               text NOT NULL,
  version            text NOT NULL,
  endpoint_id        uuid NOT NULL REFERENCES ai_endpoints(id) ON DELETE CASCADE,
  upstream_model     text NOT NULL,
  price_in_per_mtok  numeric NOT NULL DEFAULT 0,
  price_out_per_mtok numeric NOT NULL DEFAULT 0,
  context_tokens     int NOT NULL DEFAULT 0,
  status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active','deprecated')),
  notes              text NOT NULL DEFAULT '',
  created_by         text NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name, version)
);

CREATE TABLE ai_aliases (
  tenant_id      uuid NOT NULL,
  cell_id        text NOT NULL,
  alias          text NOT NULL,
  targets        uuid[] NOT NULL,
  allowed_roles  text[] NOT NULL DEFAULT '{}',
  agents_allowed boolean NOT NULL DEFAULT false,
  updated_by     text NOT NULL,
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, alias)
);

CREATE TABLE ai_alias_history (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  alias       text NOT NULL,
  targets     uuid[] NOT NULL,
  changed_by  text NOT NULL,
  changed_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ai_policy (
  tenant_id         uuid PRIMARY KEY,
  cell_id           text NOT NULL,
  allowed_regions   text[] NOT NULL DEFAULT '{}',
  redaction_mode    text NOT NULL DEFAULT 'redact' CHECK (redaction_mode IN ('redact','block','off')),
  extra_patterns    text[] NOT NULL DEFAULT '{}',
  user_daily_tokens bigint NOT NULL DEFAULT 0,
  user_daily_cost   numeric NOT NULL DEFAULT 0,
  rpm               int NOT NULL DEFAULT 60,
  kill_switch       boolean NOT NULL DEFAULT false,
  kill_reason       text,
  updated_by        text NOT NULL,
  updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ai_agents (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL,
  cell_id             text NOT NULL,
  account_id          uuid NOT NULL,
  name                text NOT NULL,
  owner_id            uuid NOT NULL,
  purpose             text NOT NULL,
  version             text NOT NULL DEFAULT '1',
  mode                text NOT NULL CHECK (mode IN ('assisted','supervised','autonomous')),
  scopes              text[] NOT NULL DEFAULT '{}',
  tools               text[] NOT NULL DEFAULT '{}',
  max_risk            text NOT NULL DEFAULT 'write' CHECK (max_risk IN ('read','write','destructive')),
  daily_tokens        bigint NOT NULL DEFAULT 0,
  daily_cost          numeric NOT NULL DEFAULT 0,
  tool_calls_per_hour int NOT NULL DEFAULT 0,
  egress              text[] NOT NULL DEFAULT '{}',
  retention_days      int NOT NULL DEFAULT 30,
  expires_at          timestamptz NOT NULL,
  status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked','expired')),
  status_reason       text,
  created_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE ai_requests (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL,
  cell_id        text NOT NULL,
  principal      text NOT NULL,
  agent_id       uuid,
  alias          text NOT NULL,
  model_id       uuid,
  endpoint_id    uuid,
  classification text NOT NULL,
  status         text NOT NULL CHECK (status IN ('succeeded','failed','refused')),
  refusal        text,
  input_tokens   int NOT NULL DEFAULT 0,
  output_tokens  int NOT NULL DEFAULT 0,
  cost           numeric NOT NULL DEFAULT 0,
  redactions     jsonb NOT NULL DEFAULT '{}',
  injection      jsonb NOT NULL DEFAULT '[]',
  attempts       jsonb NOT NULL DEFAULT '[]',
  latency_ms     double precision NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_requests_principal ON ai_requests(tenant_id, principal, created_at DESC);

CREATE TABLE ai_tools (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  name         text NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('mcp','openapi','sdk','cli','event','webhook')),
  description  text NOT NULL DEFAULT '',
  risk         text NOT NULL CHECK (risk IN ('read','write','destructive')),
  permission   text NOT NULL DEFAULT '',
  target_url   text NOT NULL DEFAULT '',
  input_schema jsonb NOT NULL DEFAULT '{}',
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE ai_tool_calls (
  id                 uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL,
  cell_id            text NOT NULL,
  agent_id           uuid NOT NULL REFERENCES ai_agents(id) ON DELETE CASCADE,
  tool_id            uuid NOT NULL REFERENCES ai_tools(id) ON DELETE CASCADE,
  arguments          jsonb NOT NULL DEFAULT '{}',
  arguments_sha256   text NOT NULL,
  context_request_id uuid,
  context_tool_call_id uuid,
  decision           text NOT NULL CHECK (decision IN ('allow','needs_approval','deny')),
  reasons            text[] NOT NULL DEFAULT '{}',
  status             text NOT NULL CHECK (status IN ('allowed','pending','approved','rejected','denied','completed','failed')),
  decided_by         text,
  decided_at         timestamptz,
  result             jsonb,
  result_injection   jsonb NOT NULL DEFAULT '[]',
  created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_tool_calls_agent ON ai_tool_calls(agent_id, created_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ai_endpoints','ai_models','ai_aliases','ai_alias_history','ai_policy','ai_agents','ai_requests','ai_tools','ai_tool_calls']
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
