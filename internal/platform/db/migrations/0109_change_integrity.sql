-- Approvals are bound to the exact plan they were given for (CAP-CHG-003, CAP-SEC-010).
-- plan_digest: digest of the plan the change is waiting on or ran with.
-- connection_digest: where and how the plan was made; editing the connection makes it stale.
-- plan_expires_at: an approval may only be given before this time.
-- replans: how often the plan went stale and was made again.
-- execution: what is known about the apply step, separate from the change's status.
-- policy_input: the facts policy was decided on, so it can be decided again at approval.
ALTER TABLE change_requests
  ADD COLUMN plan_digest       text NOT NULL DEFAULT '',
  ADD COLUMN connection_digest text NOT NULL DEFAULT '',
  ADD COLUMN plan_expires_at   timestamptz,
  ADD COLUMN replans           int  NOT NULL DEFAULT 0,
  ADD COLUMN policy_input      jsonb,
  ADD COLUMN execution         text NOT NULL DEFAULT 'not_started'
    CHECK (execution IN ('not_started','not_executed','running','reported','failed','unknown'));
-- Rows from before this migration: keep what their status says and claim nothing more.
UPDATE change_requests SET execution = CASE
  WHEN status IN ('executed','verifying','succeeded','verification_failed','inconclusive') THEN 'reported'
  WHEN status = 'executing' THEN 'running'
  WHEN status = 'partially_applied' THEN 'unknown'
  WHEN status = 'failed' AND plan IS NOT NULL THEN 'unknown'
  ELSE 'not_started' END;

-- An approval of a plan that went stale stays as history but no longer counts.
ALTER TABLE approvals
  ADD COLUMN plan_digest    text NOT NULL DEFAULT '',
  ADD COLUMN invalidated_at timestamptz;
ALTER TABLE approvals DROP CONSTRAINT approvals_change_id_decided_by_key;
CREATE UNIQUE INDEX approvals_live ON approvals(change_id, decided_by) WHERE invalidated_at IS NULL;
