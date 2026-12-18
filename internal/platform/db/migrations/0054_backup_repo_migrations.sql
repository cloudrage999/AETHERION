-- Backup repository migrations (CAP-MIG-032) reuse repository migrations with kind 'restic':
-- snapshots move between restic repositories with restic copy and are verified by tree.
ALTER TABLE registry_migrations DROP CONSTRAINT registry_migrations_kind_check;
ALTER TABLE registry_migrations ADD CONSTRAINT registry_migrations_kind_check CHECK (kind IN ('oci','git','grafana','restic'));
