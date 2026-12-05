-- Extensions: a registry shared by every organization (namespaces, publisher keys, packages and
-- signed immutable versions), and per-organization installs and invocations. Registry rows carry
-- the owning organization and a visibility; private packages are only visible to their owner.
CREATE TABLE ext_namespaces (
  name         text PRIMARY KEY,
  skeleton     text NOT NULL UNIQUE,
  owner_tenant uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  verified     boolean NOT NULL DEFAULT false,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ext_publisher_keys (
  id            uuid PRIMARY KEY,
  namespace     text NOT NULL REFERENCES ext_namespaces(name) ON DELETE CASCADE,
  public_key    text NOT NULL,
  fingerprint   text NOT NULL UNIQUE,
  added_by      text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  revoke_reason text
);

CREATE TABLE ext_packages (
  id           uuid PRIMARY KEY,
  namespace    text NOT NULL REFERENCES ext_namespaces(name) ON DELETE CASCADE,
  name         text NOT NULL,
  full_name    text NOT NULL UNIQUE,
  skeleton     text NOT NULL,
  owner_tenant uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  visibility   text NOT NULL CHECK (visibility IN ('public','private')),
  description  text NOT NULL DEFAULT '',
  installs     bigint NOT NULL DEFAULT 0,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ext_packages_search ON ext_packages USING gin (to_tsvector('simple', full_name || ' ' || description));

CREATE TABLE ext_versions (
  id             uuid PRIMARY KEY,
  package_id     uuid NOT NULL REFERENCES ext_packages(id) ON DELETE CASCADE,
  version        text NOT NULL,
  manifest       jsonb NOT NULL,
  manifest_raw   text NOT NULL,
  module         bytea NOT NULL,
  module_sha256  text NOT NULL,
  module_size    int NOT NULL,
  sbom           bytea,
  license        text NOT NULL,
  digest         text NOT NULL,
  signature      text NOT NULL,
  key_id         uuid NOT NULL REFERENCES ext_publisher_keys(id),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','yanked','revoked')),
  status_reason  text,
  published_by   text NOT NULL,
  published_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (package_id, version)
);

CREATE TABLE ext_installs (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL,
  cell_id              text NOT NULL,
  package_id           uuid NOT NULL REFERENCES ext_packages(id),
  version_id           uuid NOT NULL REFERENCES ext_versions(id),
  previous_version_id  uuid REFERENCES ext_versions(id),
  candidate_version_id uuid REFERENCES ext_versions(id),
  canary_percent       int NOT NULL DEFAULT 0 CHECK (canary_percent BETWEEN 0 AND 100),
  update_policy        text NOT NULL DEFAULT 'manual' CHECK (update_policy IN ('manual','patch','minor')),
  status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','quarantined','revoked')),
  status_reason        text,
  dependency_of        uuid REFERENCES ext_installs(id),
  config               jsonb NOT NULL DEFAULT '{}',
  webhook_secret_ref   text,
  lock                 jsonb NOT NULL DEFAULT '[]',
  artifact_id          uuid,
  admission            jsonb,
  installed_by         text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, package_id)
);

CREATE TABLE ext_invocations (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  install_id  uuid NOT NULL REFERENCES ext_installs(id) ON DELETE CASCADE,
  version_id  uuid NOT NULL REFERENCES ext_versions(id),
  canary      boolean NOT NULL DEFAULT false,
  trigger     text NOT NULL CHECK (trigger IN ('manual','event','webhook')),
  trigger_ref text NOT NULL DEFAULT '',
  status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','succeeded','failed','refused')),
  input       jsonb NOT NULL DEFAULT '{}',
  output      jsonb,
  error       text,
  stderr      text,
  duration_ms double precision,
  job_id      uuid,
  requested_by text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE INDEX ext_invocations_install ON ext_invocations(install_id, created_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ext_installs','ext_invocations']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
  END LOOP;
  -- Registry tables are shared: visibility is enforced in queries (private rows only for owner_tenant).
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON ext_namespaces, ext_publisher_keys, ext_packages, ext_versions, ext_installs, ext_invocations TO aether_app';
  END IF;
END $$;
