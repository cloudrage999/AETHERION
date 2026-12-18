-- Database version and schema upgrades (CAP-MIG-021): a migration can create its target schema
-- from the source snapshot before the data copy. The result and any error are kept.
ALTER TABLE migrations DROP CONSTRAINT migrations_status_check;
ALTER TABLE migrations ADD CONSTRAINT migrations_status_check CHECK (status IN ('draft','provisioning','assessing','assessed','cutover_pending','cut_over',
  'rolled_back','decommission_pending','decommissioned','failed'));
ALTER TABLE migrations ADD COLUMN provision jsonb, ADD COLUMN provision_error text;
