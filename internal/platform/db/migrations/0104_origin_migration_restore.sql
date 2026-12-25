-- 0098 rebuilt the origin check from an older list and dropped 'migration' (added in 0083
-- for DNS and CI migrations). Restore it alongside every later origin.
ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service','environment_guardrail','migration','brokerage','mlops'));
