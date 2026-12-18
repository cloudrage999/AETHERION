-- Documentation builds (CAP-CQS-017) on the isolated build service (CAP-EXT-006): one commit of a
-- repository built by Sphinx, Doxygen, MkDocs, Graphviz or Structurizr (C4) in a sandbox, with its log, the
-- isolation applied, and the checksum of the generated site kept in the blob store.
CREATE TABLE doc_builds (
  id                    uuid PRIMARY KEY,
  tenant_id             uuid NOT NULL,
  cell_id               text NOT NULL,
  tool                  text NOT NULL CHECK (tool IN ('sphinx','doxygen','mkdocs','graphviz','c4')),
  git_connection_id     uuid NOT NULL,
  repository            text NOT NULL,
  ref                   text NOT NULL,
  path                  text NOT NULL,
  builder_connection_id uuid NOT NULL,
  image                 text NOT NULL,
  status                text NOT NULL CHECK (status IN ('running','succeeded','failed')),
  commit_sha            text,
  exit_code             integer,
  timed_out             boolean NOT NULL DEFAULT false,
  log                   text,
  image_digest          text,
  sandbox               jsonb,
  output_files          integer,
  artifact_sha256       text,
  artifact_bytes        bigint,
  error                 text,
  evidence_id           uuid,
  run_id                uuid,
  requested_by          text NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  finished_at           timestamptz
);
CREATE INDEX doc_builds_recent ON doc_builds (tenant_id, repository, created_at DESC);

ALTER TABLE doc_builds ENABLE ROW LEVEL SECURITY;
ALTER TABLE doc_builds FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON doc_builds USING (
    current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true))
  WITH CHECK (current_setting('app.system', true) = 'on' OR tenant_id::text = current_setting('app.tenant_id', true));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON doc_builds TO aether_app;
  END IF;
END $$;
