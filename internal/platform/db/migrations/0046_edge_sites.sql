-- Edge agents for hybrid and restricted networks (CAP-KRN-003). A connection may be pinned
-- to a site: its jobs carry the site and only an edge agent of the same organization and
-- site may claim them. Edge agents are workers enrolled with workload identity (mTLS) for
-- one organization and site; they connect outbound only and never claim central work.
ALTER TABLE connections ADD COLUMN site text CHECK (site ~ '^[a-z0-9][a-z0-9-]{0,62}$');
ALTER TABLE jobs ADD COLUMN site text;
CREATE INDEX jobs_site_runnable ON jobs (site, pool, next_run_at) WHERE site IS NOT NULL AND status IN ('queued','leased');

ALTER TABLE workers ADD COLUMN tenant_id uuid, ADD COLUMN site text,
  ADD CONSTRAINT workers_edge CHECK ((tenant_id IS NULL) = (site IS NULL));
ALTER TABLE worker_enrollments ADD COLUMN tenant_id uuid, ADD COLUMN site text,
  ADD CONSTRAINT worker_enrollments_edge CHECK ((tenant_id IS NULL) = (site IS NULL));
