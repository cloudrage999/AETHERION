-- Installation subscription (CAP-ADM-005, non-billing): signed license documents installed by
-- platform administrators. Platform-level, like workers: no tenant column.
CREATE TABLE platform_licenses (
  id           uuid PRIMARY KEY,
  license_id   text NOT NULL,
  customer     text NOT NULL,
  edition      text NOT NULL,
  expires_at   timestamptz NOT NULL,
  key_id       text NOT NULL,
  document     text NOT NULL,
  installed_by text NOT NULL,
  installed_at timestamptz NOT NULL DEFAULT now(),
  removed_by   text,
  removed_at   timestamptz
);
CREATE UNIQUE INDEX platform_licenses_active ON platform_licenses ((true)) WHERE removed_at IS NULL;

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE ON platform_licenses TO aether_app;
  END IF;
END $$;
