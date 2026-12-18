-- Cost-aware architecture planning and provider comparison (CAP-FIN-010, CAP-FIN-011,
-- CAP-NEX-035). Prices are entered with a source; nothing is fetched or invented.
CREATE TABLE cost_rate_cards (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  provider    text NOT NULL,
  currency    char(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  prices      jsonb NOT NULL,
  source      text NOT NULL CHECK (source <> ''),
  valid_from  timestamptz,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE cost_plans (
  id                  uuid PRIMARY KEY,
  tenant_id           uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id             text NOT NULL,
  name                text NOT NULL,
  project_id          uuid REFERENCES projects(id) ON DELETE SET NULL,
  alternatives        jsonb NOT NULL,
  status              text NOT NULL CHECK (status IN ('open','decided')),
  chosen_alternative  text,
  chosen_rate_card_id uuid REFERENCES cost_rate_cards(id) ON DELETE SET NULL,
  projected_monthly   numeric(18,2),
  projected_currency  char(3),
  rationale           text,
  decided_by          text,
  decided_at          timestamptz,
  created_by          text NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['cost_rate_cards','cost_plans']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
      WITH CHECK (
        current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))$p$, t);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO aether_app', t);
    END IF;
  END LOOP;
END $$;
