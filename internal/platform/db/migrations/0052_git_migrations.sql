-- Source-control migrations (CAP-MIG-025) reuse repository migrations: kind 'git' mirrors the
-- branches and tags of Git repositories between servers, kind 'oci' copies registry tags.
ALTER TABLE registry_migrations ADD COLUMN kind text NOT NULL DEFAULT 'oci' CHECK (kind IN ('oci','git'));
