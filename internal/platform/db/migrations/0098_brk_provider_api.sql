-- Resource acquisition through provider APIs (CAP-BRK-008): a provider_api offering names a
-- connection and a provisioning operation; an approved request runs it as a change.
ALTER TABLE brk_offerings ADD COLUMN provision jsonb;
ALTER TABLE brk_requests ADD COLUMN params jsonb NOT NULL DEFAULT '{}';
ALTER TABLE brk_requests ADD COLUMN change_id uuid;
ALTER TABLE brk_requests ADD COLUMN requester_user_id uuid;
ALTER TABLE brk_requests DROP CONSTRAINT brk_requests_method_check;
ALTER TABLE brk_requests ADD CONSTRAINT brk_requests_method_check CHECK (method IN ('internal_allocation','customer_account','contract','provider_api'));
ALTER TABLE brk_requests DROP CONSTRAINT brk_requests_status_check;
ALTER TABLE brk_requests ADD CONSTRAINT brk_requests_status_check CHECK (status IN ('allocation_requested','submitted','approved','awaiting_fulfilment','ordered','provisioning','fulfilled','failed','rejected','cancelled'));
CREATE INDEX brk_requests_change ON brk_requests (change_id) WHERE change_id IS NOT NULL;
ALTER TABLE change_requests DROP CONSTRAINT IF EXISTS change_requests_origin_check;
ALTER TABLE change_requests ADD CONSTRAINT change_requests_origin_check
  CHECK (origin IN ('user','environment_apply','environment_teardown','drift_remediation','failover','self_service','environment_guardrail','brokerage'));
