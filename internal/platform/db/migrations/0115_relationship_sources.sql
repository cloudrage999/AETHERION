-- Two connections can see the same relationship. The graph keeps one live row for it, and this
-- table keeps who sees it, so that it ends only when nobody sees it any more.
CREATE TABLE relationship_sources (
  relationship_id  uuid NOT NULL REFERENCES relationships(id) ON DELETE CASCADE,
  tenant_id        uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  source           text NOT NULL,
  confidence       real NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  discovery_method text NOT NULL CHECK (discovery_method IN ('declared','observed_config','observed_runtime','inferred')),
  last_seen        timestamptz NOT NULL,
  PRIMARY KEY (relationship_id, source)
);
CREATE INDEX relationship_sources_source ON relationship_sources(tenant_id, source);
INSERT INTO relationship_sources(relationship_id,tenant_id,source,confidence,discovery_method,last_seen)
  SELECT id,tenant_id,source,confidence,discovery_method,last_seen FROM relationships WHERE valid_to IS NULL;
ALTER TABLE relationship_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE relationship_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON relationship_sources USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON relationship_sources TO aether_app;
  END IF;
END $$;
