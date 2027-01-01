-- A claim reads the head of each organization's queue, in each pool, from this index.
CREATE INDEX jobs_queue_head ON jobs(tenant_id, pool, site, next_run_at) WHERE status = 'queued';
-- Used by nothing any more: every claim starts from the organization.
DROP INDEX jobs_claim;
