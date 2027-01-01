-- Updates of the installation itself: checked, approved, installed by a person, and verified by the
-- new version. Platform-level, like workers and licenses: no tenant column.
CREATE TABLE platform_updates (
  id            uuid PRIMARY KEY,
  cell_id       text NOT NULL,
  from_version  text NOT NULL,
  to_version    text NOT NULL,
  package       text NOT NULL DEFAULT '',
  note          text NOT NULL,
  status        text NOT NULL CHECK (status IN ('requested','approved','installing','verified','failed','cancelled')),
  requested_by  text NOT NULL,
  requester_id  uuid NOT NULL,
  requested_at  timestamptz NOT NULL DEFAULT now(),
  approved_by   text,
  approved_at   timestamptz,
  approved_alone boolean NOT NULL DEFAULT false, -- there was no second administrator to ask
  backup        jsonb,
  started_by    text,
  started_at    timestamptz,
  start_checks  jsonb,
  waived_reason text NOT NULL DEFAULT '',
  before        jsonb,
  seen_at       timestamptz,
  finished_at   timestamptz,
  result        jsonb,
  closed_by     text,
  close_reason  text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX platform_updates_open ON platform_updates(cell_id) WHERE status IN ('requested','approved','installing');

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE ON platform_updates TO aether_app;
  END IF;
END $$;
