-- Software supply chain: artifacts, SBOMs, advisories, signatures, attestations and policy
-- (CAP-SEC-021/022/023/024/025).

CREATE TABLE sc_artifacts (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  name       text NOT NULL,
  digest     text NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('container_image','archive','binary','package','other')),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, digest)
);

CREATE TABLE sc_sboms (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  artifact_id     uuid NOT NULL REFERENCES sc_artifacts(id) ON DELETE CASCADE,
  format          text NOT NULL CHECK (format IN ('cyclonedx','spdx')),
  spec_version    text NOT NULL,
  document_sha256 text NOT NULL,
  components      int NOT NULL,
  evidence_id     uuid REFERENCES evidence(id),
  uploaded_by     text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sc_sboms_artifact ON sc_sboms(artifact_id, created_at DESC);

CREATE TABLE sc_components (
  id        uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id   text NOT NULL,
  sbom_id   uuid NOT NULL REFERENCES sc_sboms(id) ON DELETE CASCADE,
  name      text NOT NULL,
  version   text NOT NULL,
  purl      text NOT NULL DEFAULT '',
  ecosystem text NOT NULL DEFAULT '',
  package   text NOT NULL DEFAULT '',
  licenses  text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX sc_components_sbom ON sc_components(sbom_id);
CREATE INDEX sc_components_pkg ON sc_components(tenant_id, ecosystem, package);

CREATE TABLE sc_advisories (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  id          text NOT NULL,
  aliases     text[] NOT NULL DEFAULT '{}',
  summary     text NOT NULL DEFAULT '',
  severity    text NOT NULL CHECK (severity IN ('critical','high','medium','low','unknown')),
  affected    jsonb NOT NULL,
  modified_at timestamptz,
  withdrawn   boolean NOT NULL DEFAULT false,
  imported_by text NOT NULL,
  imported_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE sc_vuln_exceptions (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  advisory_id text NOT NULL,
  artifact_id uuid REFERENCES sc_artifacts(id) ON DELETE CASCADE,
  reason      text NOT NULL CHECK (length(reason) BETWEEN 10 AND 2000),
  expires_at  timestamptz NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sc_signatures (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  artifact_id uuid NOT NULL REFERENCES sc_artifacts(id) ON DELETE CASCADE,
  key_id      text NOT NULL,
  payload     bytea NOT NULL,
  signature   bytea NOT NULL,
  signed_by   text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sc_attestations (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  artifact_id    uuid NOT NULL REFERENCES sc_artifacts(id) ON DELETE CASCADE,
  predicate_type text NOT NULL,
  envelope       jsonb NOT NULL,
  key_id         text NOT NULL,
  source         text NOT NULL CHECK (source IN ('signed','imported')),
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sc_policy (
  tenant_id          uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id            text NOT NULL,
  require_signature  boolean NOT NULL DEFAULT true,
  require_provenance boolean NOT NULL DEFAULT false,
  require_sbom       boolean NOT NULL DEFAULT true,
  block_severity     text NOT NULL DEFAULT 'critical' CHECK (block_severity IN ('critical','high','medium','low','none')),
  license_allow      text[] NOT NULL DEFAULT '{}',
  license_deny       text[] NOT NULL DEFAULT '{}',
  unknown_license    text NOT NULL DEFAULT 'warn' CHECK (unknown_license IN ('warn','deny')),
  updated_by         text NOT NULL,
  updated_at         timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['sc_artifacts','sc_sboms','sc_components','sc_advisories','sc_vuln_exceptions','sc_signatures','sc_attestations','sc_policy']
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
