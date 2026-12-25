-- Provider marketplace feeds for brokerage (CAP-BRK-012).
ALTER TABLE brk_offerings DROP CONSTRAINT IF EXISTS brk_offerings_source_check;
ALTER TABLE brk_offerings ADD CONSTRAINT brk_offerings_source_check
  CHECK (source IN ('internal','provider_api','customer_account','contract','marketplace'));
ALTER TABLE brk_offerings DROP CONSTRAINT IF EXISTS brk_offerings_price_source_check;
ALTER TABLE brk_offerings ADD CONSTRAINT brk_offerings_price_source_check
  CHECK (price_source IN ('manual','imported','contract','internal','marketplace'));
CREATE TABLE brk_marketplace_feeds (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  name            text NOT NULL,
  url             text NOT NULL,
  publisher       text NOT NULL,
  public_key      text NOT NULL,
  key_fingerprint text NOT NULL,
  status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active','failed','paused')),
  sequence        bigint NOT NULL DEFAULT 0,
  issued_at       timestamptz,
  expires_at      timestamptz,
  last_fetched_at timestamptz,
  last_error      text,
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
ALTER TABLE brk_offerings ADD COLUMN marketplace_feed_id uuid REFERENCES brk_marketplace_feeds(id) ON DELETE SET NULL;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['brk_marketplace_feeds'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aether_app', t);
    END IF;
  END LOOP;
END $$;

