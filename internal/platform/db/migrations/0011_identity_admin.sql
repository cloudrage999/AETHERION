-- Identity and administration: service accounts (TEN-007), session management (TEN-012),
-- delegated short-lived tokens (TEN-017), organisation settings (ADM-001), projects and
-- products with membership (PRJ-001/004), notifications (CMD-003) and access reviews (SEC-012).

ALTER TABLE users ADD COLUMN kind text NOT NULL DEFAULT 'human' CHECK (kind IN ('human','service'));
ALTER TABLE users ADD COLUMN service_tenant_id uuid REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE users ADD COLUMN service_owner_id uuid REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN description text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN disabled_at timestamptz;
ALTER TABLE users ADD CONSTRAINT users_service_scope CHECK (kind = 'human' OR (service_tenant_id IS NOT NULL AND password_hash IS NULL));

ALTER TABLE api_tokens ADD COLUMN parent_token_id uuid REFERENCES api_tokens(id) ON DELETE CASCADE;
ALTER TABLE api_tokens ADD COLUMN created_by uuid REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE api_tokens ADD COLUMN purpose text NOT NULL DEFAULT '';

ALTER TABLE sessions ADD COLUMN revoked_by text;
ALTER TABLE sessions ADD COLUMN revoke_reason text;
ALTER TABLE sessions ADD COLUMN last_seen_at timestamptz;

CREATE TABLE org_settings (
  tenant_id   uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  settings    jsonb NOT NULL DEFAULT '{}',
  updated_at  timestamptz NOT NULL DEFAULT now(),
  updated_by  text NOT NULL
);

ALTER TABLE projects ADD COLUMN kind text NOT NULL DEFAULT 'project' CHECK (kind IN ('project','product'));
ALTER TABLE projects ADD COLUMN access text NOT NULL DEFAULT 'open' CHECK (access IN ('open','members'));
ALTER TABLE projects ADD COLUMN archived_at timestamptz;

CREATE TABLE project_members (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  project_id  uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('lead','contributor','viewer')),
  added_by    text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, user_id)
);
CREATE INDEX project_members_user ON project_members(tenant_id, user_id);

CREATE TABLE notifications (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind        text NOT NULL,
  title       text NOT NULL,
  body        text NOT NULL DEFAULT '',
  link        text NOT NULL DEFAULT '',
  event_id    uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  read_at     timestamptz,
  UNIQUE (user_id, event_id, kind)
);
CREATE INDEX notifications_inbox ON notifications(tenant_id, user_id, created_at DESC);

CREATE TABLE access_reviews (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  name         text NOT NULL,
  status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open','completed')),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  due_at       timestamptz,
  completed_at timestamptz,
  completed_by text,
  evidence_id  uuid
);

CREATE TABLE access_review_items (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  review_id    uuid NOT NULL REFERENCES access_reviews(id) ON DELETE CASCADE,
  subject_kind text NOT NULL CHECK (subject_kind IN ('member','api_token','service_account')),
  subject_id   uuid NOT NULL,
  user_id      uuid,
  label        text NOT NULL,
  access       text NOT NULL,
  last_used_at timestamptz,
  decision     text CHECK (decision IN ('keep','revoke')),
  decided_by   text,
  decided_at   timestamptz,
  note         text NOT NULL DEFAULT '',
  applied      boolean NOT NULL DEFAULT false
);
CREATE INDEX access_review_items_review ON access_review_items(review_id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['org_settings','project_members','notifications','access_reviews','access_review_items']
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

-- Connection administration (CMD-003): rename/re-tier/re-scope and retirement.
ALTER TABLE connections ADD COLUMN retired_at timestamptz;
ALTER TABLE connections ADD COLUMN retired_by text;
ALTER TABLE connections ADD COLUMN retire_reason text;
ALTER TABLE connections ADD COLUMN updated_at timestamptz;
