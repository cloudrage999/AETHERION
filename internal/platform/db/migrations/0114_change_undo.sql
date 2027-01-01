-- A change can be taken back by another change, which goes through the same pipeline.
ALTER TABLE change_requests ADD COLUMN undoes uuid REFERENCES change_requests(id) ON DELETE SET NULL;
CREATE INDEX change_requests_undoes ON change_requests (undoes) WHERE undoes IS NOT NULL;
ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service','environment_guardrail','migration','brokerage','mlops','undo'));
