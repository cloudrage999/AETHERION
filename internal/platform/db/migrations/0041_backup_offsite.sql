-- Offsite and immutable backup copies (CAP-BDR-003/004). A copy is the tenant-encrypted
-- artifact exactly as the control plane stores it: the offsite store never sees plaintext
-- and cannot read it without the platform master key. Copies are written by the execution
-- plane to an object-storage connection, optionally under S3 object lock.

ALTER TABLE backup_policies
  ADD COLUMN offsite_connection_id uuid REFERENCES connections(id),
  ADD COLUMN offsite_bucket        text,
  ADD COLUMN offsite_prefix        text NOT NULL DEFAULT 'aetherion-backups',
  ADD COLUMN lock_mode             text NOT NULL DEFAULT 'none' CHECK (lock_mode IN ('none','governance','compliance')),
  ADD COLUMN lock_days             int CHECK (lock_days BETWEEN 1 AND 3650);

-- SHA-256 of the encrypted artifact as stored, so a copy can be checked end to end.
ALTER TABLE backups ADD COLUMN artifact_sha256 text;

CREATE TABLE backup_copies (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  backup_id      uuid NOT NULL REFERENCES backups(id),
  connection_id  uuid NOT NULL REFERENCES connections(id),
  path           text NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('copy','recover')),
  status         text NOT NULL CHECK (status IN ('running','copied','recovered','failed')),
  lock_mode      text NOT NULL DEFAULT 'none' CHECK (lock_mode IN ('none','governance','compliance')),
  retain_until   timestamptz,
  version_id     text,
  size_bytes     bigint,
  sha256         text,           -- of the encrypted artifact
  source_copy_id uuid REFERENCES backup_copies(id),
  reported       jsonb,          -- what the store reported after the write, read back
  requested_by   text NOT NULL,
  run_id         uuid,
  error          text,
  started_at     timestamptz NOT NULL DEFAULT now(),
  finished_at    timestamptz,
  evidence_id    uuid
);
CREATE INDEX backup_copies_backup ON backup_copies(backup_id, started_at DESC);

ALTER TABLE backup_copies ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_copies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON backup_copies USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON backup_copies TO aether_app;
  END IF;
END $$;
