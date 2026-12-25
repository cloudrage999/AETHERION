-- Kubernetes workload migrations (CAP-MIG-024) reuse the repository migration lifecycle:
-- sync and verify passes in workers, cutover with a second approver.
ALTER TABLE registry_migrations DROP CONSTRAINT registry_migrations_kind_check;
ALTER TABLE registry_migrations ADD CONSTRAINT registry_migrations_kind_check CHECK (kind IN ('oci','git','grafana','restic','vm','k8s'));
