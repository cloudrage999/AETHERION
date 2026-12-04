-- Phase 4: signed blueprints, environments and verified teardown (CAP-ENV-001..012, CAP-RPF-006/008).

-- Per-organization Ed25519 signing keys. The private key is sealed with the platform master key
-- (AES-256-GCM, bound to tenant and key id) and never leaves the control plane.
CREATE TABLE signing_keys (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  key_id          text NOT NULL,
  algorithm       text NOT NULL DEFAULT 'ed25519',
  public_key      bytea NOT NULL,
  nonce           bytea NOT NULL,
  private_key_ct  bytea NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  revoked_at      timestamptz,
  UNIQUE (tenant_id, key_id)
);

-- Private blueprint registry. Published versions are immutable (enforced by trigger below).
CREATE TABLE blueprints (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  name          text NOT NULL,
  version       text NOT NULL,
  title         text NOT NULL DEFAULT '',
  description   text NOT NULL DEFAULT '',
  spec          jsonb NOT NULL,
  digest        text NOT NULL,
  status        text NOT NULL CHECK (status IN ('draft','published','retired')),
  signature     bytea,
  key_id        text,
  created_by    uuid REFERENCES users(id),
  published_by  uuid REFERENCES users(id),
  published_at  timestamptz,
  retired_reason text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name, version)
);
CREATE INDEX blueprints_tenant ON blueprints(tenant_id, name, created_at DESC);

CREATE FUNCTION blueprints_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status <> 'draft' AND (NEW.spec IS DISTINCT FROM OLD.spec OR NEW.digest IS DISTINCT FROM OLD.digest
      OR NEW.signature IS DISTINCT FROM OLD.signature OR NEW.version IS DISTINCT FROM OLD.version OR NEW.name IS DISTINCT FROM OLD.name) THEN
    RAISE EXCEPTION 'published blueprint % % is immutable', OLD.name, OLD.version;
  END IF;
  IF OLD.status = 'retired' AND NEW.status <> 'retired' THEN
    RAISE EXCEPTION 'retired blueprint % % cannot be reactivated', OLD.name, OLD.version;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER blueprints_immutable BEFORE UPDATE ON blueprints FOR EACH ROW EXECUTE FUNCTION blueprints_immutable();

-- Environments: an installed blueprint with desired state, owner, bindings and TTL.
CREATE TABLE environments (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  project_id    uuid REFERENCES projects(id) ON DELETE SET NULL,
  name          text NOT NULL,
  type          text NOT NULL,
  blueprint_id  uuid NOT NULL REFERENCES blueprints(id),
  inputs        jsonb NOT NULL DEFAULT '{}',
  bindings      jsonb NOT NULL DEFAULT '{}',
  status        text NOT NULL CHECK (status IN ('provisioning','ready','failed','tearing_down','torn_down','teardown_failed')),
  owner         text NOT NULL,
  expires_at    timestamptz,
  teardown_reason text,
  error         text,
  evidence_id   uuid REFERENCES evidence(id),
  created_by    uuid NOT NULL REFERENCES users(id),
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX environments_live_name ON environments(tenant_id, name) WHERE status <> 'torn_down';
CREATE INDEX environments_tenant ON environments(tenant_id, created_at DESC);
CREATE INDEX environments_expiry ON environments(expires_at) WHERE expires_at IS NOT NULL AND status IN ('ready','failed');

-- One row per blueprint resource; each apply/teardown is an ordinary change request.
CREATE TABLE environment_resources (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL,
  cell_id             text NOT NULL,
  environment_id      uuid NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  resource_id         text NOT NULL,
  position            int NOT NULL,
  title               text NOT NULL DEFAULT '',
  binding             text NOT NULL,
  connection_id       uuid NOT NULL REFERENCES connections(id),
  operation           text NOT NULL,
  params              jsonb NOT NULL,
  depends_on          text[] NOT NULL DEFAULT '{}',
  teardown_operation  text,
  teardown_params     jsonb,
  status              text NOT NULL CHECK (status IN ('pending','applying','applied','failed','skipped',
                        'tearing_down','torn_down','teardown_failed','retained')),
  change_id           uuid REFERENCES change_requests(id),
  teardown_change_id  uuid REFERENCES change_requests(id),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (environment_id, resource_id)
);
CREATE INDEX environment_resources_change ON environment_resources(change_id) WHERE change_id IS NOT NULL;
CREATE INDEX environment_resources_teardown ON environment_resources(teardown_change_id) WHERE teardown_change_id IS NOT NULL;

-- Changes created by environment orchestration record where they came from, so policy can
-- recognise the teardown of a resource the same environment created (rule R016).
ALTER TABLE change_requests ADD COLUMN environment_id uuid REFERENCES environments(id) ON DELETE SET NULL;
ALTER TABLE change_requests ADD COLUMN origin text NOT NULL DEFAULT 'user'
  CHECK (origin IN ('user','environment_apply','environment_teardown'));
CREATE INDEX change_requests_environment ON change_requests(environment_id) WHERE environment_id IS NOT NULL;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['signing_keys','blueprints','environments','environment_resources']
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
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON signing_keys, blueprints, environments, environment_resources TO aether_app;
  END IF;
END $$;
