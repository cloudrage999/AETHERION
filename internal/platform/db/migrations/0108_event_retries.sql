-- Events are retried per consumer with a growing delay instead of ~10 s of tight retries
-- (CAP-KRN-010). next_attempt_at is when a failed event may be delivered again.
ALTER TABLE outbox ADD COLUMN next_attempt_at timestamptz NOT NULL DEFAULT now();
DROP INDEX outbox_pending;
CREATE INDEX outbox_pending ON outbox(next_attempt_at, occurred_at) WHERE delivered_at IS NULL;
CREATE INDEX outbox_delivered ON outbox(delivered_at) WHERE delivered_at IS NOT NULL;
CREATE INDEX inbox_processed ON inbox(processed_at);
