-- Cell directory for managed and customer-controlled cells (CAP-DPL-007, CAP-DPL-008). A
-- global management plane keeps one row per cell; each cell reports outbound to it with its
-- own token. The directory never holds tenant data: only organization slugs for routing,
-- version, health and counts.
CREATE TABLE directory_cells (
  id             text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name           text NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('managed','customer')),
  region         text NOT NULL DEFAULT '',
  residency      text[] NOT NULL DEFAULT '{}',
  public_url     text NOT NULL,
  token_hash     text NOT NULL,
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
  last_report    jsonb,
  last_report_at timestamptz,
  report_count   bigint NOT NULL DEFAULT 0,
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE directory_routes (
  org_slug   text PRIMARY KEY,
  cell_id    text NOT NULL REFERENCES directory_cells(id),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Administrative changes to the directory, kept like worker_events (no tenant owns them).
CREATE TABLE directory_events (
  id       bigserial PRIMARY KEY,
  cell_id  text NOT NULL,
  action   text NOT NULL,
  actor    text NOT NULL,
  detail   jsonb NOT NULL DEFAULT '{}',
  at       timestamptz NOT NULL DEFAULT now()
);

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON directory_cells, directory_routes TO aether_app;
    GRANT SELECT, INSERT ON directory_events TO aether_app;
    GRANT USAGE ON SEQUENCE directory_events_id_seq TO aether_app;
  END IF;
END $$;
