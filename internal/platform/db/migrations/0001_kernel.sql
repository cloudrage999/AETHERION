-- AETHERION kernel schema. See ADR-0003, ADR-0004, ADR-0006, ADR-0009.
-- Every tenant-owned table carries tenant_id and cell_id; RLS is forced on them.

CREATE TABLE cells (
  id          text PRIMARY KEY,
  name        text NOT NULL,
  region      text NOT NULL DEFAULT 'local',
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id             uuid PRIMARY KEY,
  email          text NOT NULL UNIQUE,
  display_name   text NOT NULL,
  password_hash  text,
  is_platform_admin boolean NOT NULL DEFAULT false,
  disabled       boolean NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_login_at  timestamptz
);

CREATE TABLE organizations (
  id          uuid PRIMARY KEY,
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name        text NOT NULL,
  cell_id     text NOT NULL REFERENCES cells(id),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE cell_placements (
  tenant_id   uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL REFERENCES cells(id),
  placed_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('owner','admin','operator','developer','approver','viewer','auditor')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX memberships_user ON memberships(user_id);

CREATE TABLE sessions (
  id          uuid PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  bytea NOT NULL UNIQUE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  user_agent  text,
  ip          text
);

CREATE TABLE api_tokens (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        text NOT NULL,
  token_hash  bytea NOT NULL UNIQUE,
  scopes      text[] NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  last_used_at timestamptz
);

CREATE TABLE projects (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  slug        text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name        text NOT NULL,
  description text NOT NULL DEFAULT '',
  owner_ref   text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, slug)
);

-- Hash-chained audit log (ADR-0009). Append-only by convention and by trigger.
CREATE TABLE audit_log (
  tenant_id     uuid NOT NULL,
  seq           bigint NOT NULL,
  cell_id       text NOT NULL,
  ts            timestamptz NOT NULL,
  actor         text NOT NULL,
  actor_kind    text NOT NULL,
  action        text NOT NULL,
  target        text NOT NULL,
  outcome       text NOT NULL,
  request_id    text NOT NULL DEFAULT '',
  payload       jsonb NOT NULL DEFAULT '{}',
  payload_hash  text NOT NULL,
  prev_hash     text NOT NULL,
  entry_hash    text NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX audit_log_ts ON audit_log(tenant_id, ts DESC);

CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('app.audit_maintenance', true) = 'on' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- Transactional outbox and inbox (ADR-0005).
CREATE TABLE outbox (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL,
  cell_id         text NOT NULL,
  type            text NOT NULL,
  schema_version  int  NOT NULL DEFAULT 1,
  correlation_id  text NOT NULL,
  causation_id    text NOT NULL DEFAULT '',
  payload         jsonb NOT NULL,
  occurred_at     timestamptz NOT NULL DEFAULT now(),
  delivered_at    timestamptz,
  attempts        int NOT NULL DEFAULT 0,
  last_error      text
);
CREATE INDEX outbox_pending ON outbox(occurred_at) WHERE delivered_at IS NULL;

CREATE TABLE inbox (
  consumer      text NOT NULL,
  message_id    uuid NOT NULL,
  processed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (consumer, message_id)
);

-- Durable workflow engine (ADR-0004).
CREATE TABLE workflow_runs (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL,
  cell_id         text NOT NULL,
  kind            text NOT NULL,
  definition_version int NOT NULL DEFAULT 1,
  subject         text NOT NULL,
  status          text NOT NULL CHECK (status IN ('running','succeeded','failed','cancelled')),
  correlation_id  text NOT NULL,
  started_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  error           text
);
CREATE INDEX workflow_runs_tenant ON workflow_runs(tenant_id, created_at DESC);

CREATE TABLE jobs (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL,
  cell_id         text NOT NULL,
  run_id          uuid REFERENCES workflow_runs(id) ON DELETE CASCADE,
  pool            text NOT NULL,
  kind            text NOT NULL,
  idempotency_key text NOT NULL,
  input           jsonb NOT NULL,
  result          jsonb,
  status          text NOT NULL CHECK (status IN ('queued','leased','succeeded','failed','cancelled')),
  attempt         int NOT NULL DEFAULT 0,
  max_attempts    int NOT NULL DEFAULT 5,
  next_run_at     timestamptz NOT NULL DEFAULT now(),
  lease_owner     text,
  lease_expires_at timestamptz,
  error_class     text,
  error           text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX jobs_claim ON jobs(pool, next_run_at) WHERE status = 'queued';
CREATE INDEX jobs_lease ON jobs(lease_expires_at) WHERE status = 'leased';
CREATE INDEX jobs_run ON jobs(run_id);

-- Evidence bundles (content-addressed blobs).
CREATE TABLE evidence (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  subject       text NOT NULL,
  kind          text NOT NULL,
  blob_sha256   text NOT NULL,
  blob_uri      text NOT NULL,
  size_bytes    bigint NOT NULL,
  summary       jsonb NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX evidence_subject ON evidence(tenant_id, subject);

-- Local encrypted secret store (secret references resolve here or to env/vault).
CREATE TABLE secrets (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  nonce       bytea NOT NULL,
  ciphertext  bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

-- Provider connections. Config holds non-secret settings only; credentials are references.
CREATE TABLE connections (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  project_id    uuid REFERENCES projects(id) ON DELETE SET NULL,
  provider      text NOT NULL,
  name          text NOT NULL,
  config        jsonb NOT NULL DEFAULT '{}',
  secret_ref    text NOT NULL DEFAULT '',
  management_mode text NOT NULL DEFAULT 'observed'
                CHECK (management_mode IN ('managed','observed','external','imported','retired')),
  status        text NOT NULL DEFAULT 'new',
  last_discovery_at timestamptz,
  last_error    text,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

-- Resource graph (ADR-0003).
CREATE TABLE entities (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id          text NOT NULL,
  connection_id    uuid REFERENCES connections(id) ON DELETE SET NULL,
  project_id       uuid REFERENCES projects(id) ON DELETE SET NULL,
  type             text NOT NULL,
  name             text NOT NULL,
  provider         text NOT NULL,
  provider_ref     text NOT NULL,
  owner_ref        text NOT NULL DEFAULT '',
  management_mode  text NOT NULL DEFAULT 'observed'
                   CHECK (management_mode IN ('managed','observed','external','imported','retired')),
  lifecycle_state  text NOT NULL DEFAULT 'active',
  desired_state    jsonb,
  observed_state   jsonb NOT NULL DEFAULT '{}',
  attrs            jsonb NOT NULL DEFAULT '{}',
  classification   text NOT NULL DEFAULT 'internal',
  simulated        boolean NOT NULL DEFAULT false,
  version          int NOT NULL DEFAULT 1,
  state_hash       text NOT NULL,
  first_seen       timestamptz NOT NULL DEFAULT now(),
  last_seen        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, provider, provider_ref)
);
CREATE INDEX entities_type ON entities(tenant_id, type);
CREATE INDEX entities_name ON entities(tenant_id, lower(name));

CREATE TABLE entity_history (
  tenant_id    uuid NOT NULL,
  entity_id    uuid NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  version      int NOT NULL,
  cell_id      text NOT NULL,
  valid_from   timestamptz NOT NULL,
  valid_to     timestamptz,
  snapshot     jsonb NOT NULL,
  source       text NOT NULL,
  PRIMARY KEY (entity_id, version)
);
CREATE INDEX entity_history_time ON entity_history(tenant_id, valid_from);

CREATE TABLE relationships (
  id               uuid PRIMARY KEY,
  tenant_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id          text NOT NULL,
  src_id           uuid NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  dst_id           uuid NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  type             text NOT NULL,
  confidence       real NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  discovery_method text NOT NULL CHECK (discovery_method IN ('declared','observed_config','observed_runtime','inferred')),
  source           text NOT NULL,
  valid_from       timestamptz NOT NULL DEFAULT now(),
  valid_to         timestamptz,
  last_seen        timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX relationships_live ON relationships(tenant_id, src_id, dst_id, type) WHERE valid_to IS NULL;
CREATE INDEX relationships_src ON relationships(tenant_id, src_id, type);
CREATE INDEX relationships_dst ON relationships(tenant_id, dst_id, type);

-- Change pipeline (Blueprint ch.8, ADR-0011).
CREATE TABLE change_requests (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  project_id      uuid REFERENCES projects(id) ON DELETE SET NULL,
  connection_id   uuid NOT NULL REFERENCES connections(id),
  title           text NOT NULL,
  operation       text NOT NULL,
  params          jsonb NOT NULL,
  environment     text NOT NULL DEFAULT 'development',
  target_entity_id uuid REFERENCES entities(id) ON DELETE SET NULL,
  status          text NOT NULL,
  risk_level      text,
  risk            jsonb,
  plan            jsonb,
  impact          jsonb,
  policy          jsonb,
  verification    jsonb,
  outcome         text,
  requested_by    uuid NOT NULL REFERENCES users(id),
  run_id          uuid REFERENCES workflow_runs(id),
  evidence_id     uuid REFERENCES evidence(id),
  idempotency_key text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX change_requests_tenant ON change_requests(tenant_id, created_at DESC);

CREATE TABLE change_events (
  id          bigserial PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  change_id   uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  from_status text NOT NULL,
  to_status   text NOT NULL,
  actor       text NOT NULL,
  note        text NOT NULL DEFAULT '',
  at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX change_events_change ON change_events(change_id, id);

CREATE TABLE approvals (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  change_id   uuid NOT NULL REFERENCES change_requests(id) ON DELETE CASCADE,
  decided_by  uuid NOT NULL REFERENCES users(id),
  decision    text NOT NULL CHECK (decision IN ('approved','rejected')),
  comment     text NOT NULL DEFAULT '',
  decided_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (change_id, decided_by)
);

-- Row-level security (defence in depth; repositories also filter by tenant).
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['memberships','api_tokens','projects','audit_log','outbox','workflow_runs','jobs',
    'evidence','secrets','connections','entities','entity_history','relationships','change_requests',
    'change_events','approvals']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on'
        OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (
        current_setting('app.system', true) = 'on'
        OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
  END LOOP;
END $$;
