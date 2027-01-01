-- Inventory goes stale on its own: blast radius, drift and orphan checks are only as good as the
-- last discovery. Connections are read again on a schedule after their first discovery.
ALTER TABLE connections
  ADD COLUMN discover_every_minutes integer NOT NULL DEFAULT 360 CHECK (discover_every_minutes = 0 OR discover_every_minutes BETWEEN 5 AND 43200),
  ADD COLUMN next_discovery_at timestamptz,
  ADD COLUMN last_warnings jsonb NOT NULL DEFAULT '[]';
-- Spread the first scheduled runs so an upgrade does not start all of them at once.
SELECT set_config('app.system', 'on', true);
UPDATE connections SET next_discovery_at = now() + random() * interval '6 hours' WHERE last_discovery_at IS NOT NULL AND status <> 'retired';
CREATE INDEX connections_discovery_due ON connections(next_discovery_at) WHERE next_discovery_at IS NOT NULL;
