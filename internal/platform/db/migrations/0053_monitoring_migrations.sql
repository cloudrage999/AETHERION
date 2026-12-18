-- Monitoring migrations (CAP-MIG-029) reuse repository migrations with kind 'grafana': folders,
-- dashboards and alert rules move between Grafana servers by uid and content hash.
ALTER TABLE registry_migrations DROP CONSTRAINT registry_migrations_kind_check;
ALTER TABLE registry_migrations ADD CONSTRAINT registry_migrations_kind_check CHECK (kind IN ('oci','git','grafana'));
