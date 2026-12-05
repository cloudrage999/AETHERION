-- Project management, collaboration and knowledge: work items with epics, milestones and sprints,
-- boards, roadmaps and Gantt data, approvals and attachments, comments with mentions and decision
-- logs, traceability links, a versioned knowledge center with access control, and connectors
-- that sync work items, changes and incidents with ticketing, chat and on-call tools.
CREATE TABLE pm_settings (
  tenant_id  uuid PRIMARY KEY,
  cell_id    text NOT NULL,
  key_prefix text NOT NULL DEFAULT 'AE',
  next_seq   bigint NOT NULL DEFAULT 1,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pm_milestones (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  project_id  uuid,
  name        text NOT NULL,
  description text NOT NULL DEFAULT '',
  due_date    date,
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE pm_sprints (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  project_id  uuid,
  name        text NOT NULL,
  goal        text NOT NULL DEFAULT '',
  start_date  date NOT NULL,
  end_date    date NOT NULL CHECK (end_date >= start_date),
  status      text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','active','closed')),
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  closed_at   timestamptz,
  UNIQUE (tenant_id, name)
);

CREATE TABLE pm_items (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  key           text NOT NULL,
  project_id    uuid,
  type          text NOT NULL CHECK (type IN ('epic','story','task','bug','issue','change')),
  title         text NOT NULL,
  description   text NOT NULL DEFAULT '',
  status        text NOT NULL DEFAULT 'backlog' CHECK (status IN ('backlog','todo','in_progress','in_review','blocked','done','cancelled')),
  priority      text NOT NULL DEFAULT 'p2' CHECK (priority IN ('p0','p1','p2','p3')),
  assignee_id   uuid,
  reporter      text NOT NULL,
  parent_id     uuid REFERENCES pm_items(id),
  milestone_id  uuid REFERENCES pm_milestones(id),
  sprint_id     uuid REFERENCES pm_sprints(id),
  service_id    uuid,
  estimate      numeric,
  start_date    date,
  due_date      date,
  labels        text[] NOT NULL DEFAULT '{}',
  rank          double precision NOT NULL DEFAULT 0,
  ext_system    text,
  ext_key       text,
  ext_url       text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  closed_at     timestamptz,
  UNIQUE (tenant_id, key)
);
CREATE INDEX pm_items_status ON pm_items(tenant_id, status, rank);
CREATE INDEX pm_items_sprint ON pm_items(tenant_id, sprint_id);
CREATE UNIQUE INDEX pm_items_ext ON pm_items(tenant_id, ext_system, ext_key) WHERE ext_system IS NOT NULL;
CREATE INDEX pm_items_search ON pm_items USING gin (to_tsvector('simple', title || ' ' || description));

CREATE TABLE pm_item_deps (
  tenant_id     uuid NOT NULL,
  cell_id       text NOT NULL,
  item_id       uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  depends_on_id uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (item_id, depends_on_id),
  CHECK (item_id <> depends_on_id)
);

CREATE TABLE pm_comments (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL,
  cell_id    text NOT NULL,
  item_id    uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  kind       text NOT NULL DEFAULT 'comment' CHECK (kind IN ('comment','decision')),
  author     text NOT NULL,
  body       text NOT NULL,
  mentions   uuid[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  edited_at  timestamptz
);
CREATE INDEX pm_comments_item ON pm_comments(item_id, created_at);

CREATE TABLE pm_attachments (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  item_id      uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  name         text NOT NULL,
  content_type text NOT NULL,
  size_bytes   int NOT NULL,
  sha256       text NOT NULL,
  data         bytea NOT NULL,
  uploaded_by  text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pm_approvals (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  item_id      uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  requested_by text NOT NULL,
  approver_id  uuid NOT NULL,
  status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','withdrawn')),
  note         text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz
);

CREATE TABLE pm_links (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL,
  cell_id    text NOT NULL,
  item_id    uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  kind       text NOT NULL,
  ref        text NOT NULL,
  title      text NOT NULL DEFAULT '',
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (item_id, kind, ref)
);

CREATE TABLE pm_activity (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL,
  cell_id    text NOT NULL,
  item_id    uuid NOT NULL REFERENCES pm_items(id) ON DELETE CASCADE,
  actor      text NOT NULL,
  action     text NOT NULL,
  detail     jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX pm_activity_item ON pm_activity(item_id, created_at);

CREATE TABLE pm_docs (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  slug        text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('doc','runbook','adr','procedure','postmortem')),
  title       text NOT NULL,
  service_id  uuid,
  owner       text NOT NULL,
  visibility  text NOT NULL DEFAULT 'org' CHECK (visibility IN ('org','restricted')),
  allowed     text[] NOT NULL DEFAULT '{}',
  status      text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','archived')),
  version     int NOT NULL DEFAULT 1,
  body        text NOT NULL,
  review_due  date,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, slug)
);
CREATE INDEX pm_docs_search ON pm_docs USING gin (to_tsvector('simple', title || ' ' || body));

CREATE TABLE pm_doc_versions (
  tenant_id   uuid NOT NULL,
  cell_id     text NOT NULL,
  doc_id      uuid NOT NULL REFERENCES pm_docs(id) ON DELETE CASCADE,
  version     int NOT NULL,
  title       text NOT NULL,
  body        text NOT NULL,
  author      text NOT NULL,
  change_note text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (doc_id, version)
);

CREATE TABLE pm_connectors (
  id                 uuid PRIMARY KEY,
  tenant_id          uuid NOT NULL,
  cell_id            text NOT NULL,
  name               text NOT NULL,
  kind               text NOT NULL CHECK (kind IN ('jira','servicenow','generic','slack','teams','mattermost','pagerduty','opsgenie')),
  url                text NOT NULL,
  secret_ref         text,
  inbound_secret_ref text,
  topics             text[] NOT NULL DEFAULT '{item}',
  enabled            boolean NOT NULL DEFAULT true,
  created_by         text NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  last_delivery_at   timestamptz,
  last_error         text,
  UNIQUE (tenant_id, name)
);

CREATE TABLE pm_outbox (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL,
  cell_id      text NOT NULL,
  connector_id uuid NOT NULL REFERENCES pm_connectors(id) ON DELETE CASCADE,
  topic        text NOT NULL,
  dedup_key    text NOT NULL,
  payload      jsonb NOT NULL,
  status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','dead')),
  attempts     int NOT NULL DEFAULT 0,
  next_at      timestamptz NOT NULL DEFAULT now(),
  last_error   text,
  last_status  int,
  created_at   timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  UNIQUE (connector_id, dedup_key)
);
CREATE INDEX pm_outbox_due ON pm_outbox(status, next_at);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['pm_settings','pm_milestones','pm_sprints','pm_items','pm_item_deps','pm_comments','pm_attachments','pm_approvals',
    'pm_links','pm_activity','pm_docs','pm_doc_versions','pm_connectors','pm_outbox']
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
