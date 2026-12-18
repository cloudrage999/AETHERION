-- Customer-controlled evidence vault (CAP-XPR-008): locked copies of every evidence bundle in
-- the customer's object store; AETHERION keeps only path, version and hash.
CREATE TABLE evidence_vaults (
  tenant_id     uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  connection_id uuid NOT NULL REFERENCES connections(id),
  bucket        text NOT NULL,
  prefix        text NOT NULL,
  lock_mode     text NOT NULL CHECK (lock_mode IN ('compliance','governance')),
  retain_days   int NOT NULL CHECK (retain_days BETWEEN 1 AND 36500),
  enabled       boolean NOT NULL DEFAULT true,
  updated_by    text NOT NULL,
  updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE evidence_vault_copies (
  evidence_id        uuid PRIMARY KEY REFERENCES evidence(id) ON DELETE CASCADE,
  tenant_id          uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id            text NOT NULL,
  connection_id      uuid NOT NULL REFERENCES connections(id),
  path               text NOT NULL,
  sha256             text NOT NULL,
  lock_mode          text NOT NULL,
  retain_until       timestamptz NOT NULL,
  store_retain_until timestamptz,
  version_id         text,
  bytes              bigint,
  status             text NOT NULL CHECK (status IN ('copying','copied','verified','mismatch','missing','failed')),
  detail             text,
  copied_at          timestamptz,
  verified_at        timestamptz
);
CREATE INDEX evidence_vault_copies_status ON evidence_vault_copies (tenant_id, status);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['evidence_vaults','evidence_vault_copies']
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
