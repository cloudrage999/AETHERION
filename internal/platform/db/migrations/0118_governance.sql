-- Who may act beyond their role for a while (stand-ins, emergency access), when approved changes may
-- start (maintenance windows), what was checked before a cutover, remote access that ends with a
-- change, and audit entries sent to systems outside.

-- A stand-in takes approvals for someone who is away.
CREATE TABLE approval_stand_ins (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  from_user   uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_user     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permissions text[] NOT NULL CHECK (permissions <> '{}'),
  reason      text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  starts_at   timestamptz NOT NULL,
  ends_at     timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  ended_at    timestamptz,
  ended_by    text,
  CHECK (ends_at > starts_at),
  CHECK (from_user <> to_user)
);
CREATE INDEX approval_stand_ins_to ON approval_stand_ins(to_user, ends_at) WHERE ended_at IS NULL;

-- Who may take emergency access without asking first.
CREATE TABLE emergency_members (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('operator','approver','admin')),
  max_minutes int  NOT NULL CHECK (max_minutes BETWEEN 15 AND 480),
  added_by    text NOT NULL,
  added_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id)
);

-- One use of emergency access, or a request for it. Rows are never deleted.
CREATE TABLE emergency_access (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor        text NOT NULL,
  role         text NOT NULL CHECK (role IN ('operator','approver','admin')),
  reason       text NOT NULL CHECK (length(reason) BETWEEN 10 AND 1000),
  minutes      int  NOT NULL CHECK (minutes BETWEEN 15 AND 480),
  status       text NOT NULL CHECK (status IN ('pending','granted','denied')),
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by   text,
  decided_at   timestamptz,
  decision_note text NOT NULL DEFAULT '',
  starts_at    timestamptz,
  expires_at   timestamptz,
  ended_at     timestamptz,
  ended_by     text,
  needs_review boolean NOT NULL DEFAULT false,
  reviewed_by  text,
  reviewed_at  timestamptz,
  justified    boolean,
  review_note  text NOT NULL DEFAULT '',
  evidence_id  uuid
);
CREATE INDEX emergency_access_active ON emergency_access(user_id, expires_at) WHERE status = 'granted' AND ended_at IS NULL;
CREATE INDEX emergency_access_recent ON emergency_access(tenant_id, requested_at DESC);

-- Changes to an environment with a weekly window start only inside a window.
CREATE TABLE maintenance_windows (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  name         text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  environments text[] NOT NULL CHECK (environments <> '{}'),
  kind         text NOT NULL CHECK (kind IN ('weekly','once')),
  days         int[] NOT NULL DEFAULT '{}',   -- weekly: 0 is Sunday
  start_time   text NOT NULL DEFAULT '',      -- weekly: HH:MM in the time zone
  timezone     text NOT NULL DEFAULT 'UTC',
  starts_at    timestamptz,                   -- once
  minutes      int NOT NULL CHECK (minutes BETWEEN 15 AND 1440),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  ended_at     timestamptz,
  ended_by     text,
  end_reason   text
);
CREATE INDEX maintenance_windows_open ON maintenance_windows(tenant_id) WHERE ended_at IS NULL;

-- When a change that is approved and waits for its window is expected to start.
ALTER TABLE change_requests ADD COLUMN scheduled_for timestamptz;
CREATE INDEX change_requests_scheduled ON change_requests(tenant_id) WHERE status = 'approved' AND scheduled_for IS NOT NULL;
-- Whose authority a stand-in used.
ALTER TABLE approvals ADD COLUMN on_behalf_of uuid REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE migration_approvals ADD COLUMN environment text NOT NULL DEFAULT 'production';
ALTER TABLE migration_approvals ADD COLUMN readiness jsonb;
ALTER TABLE migration_approvals ADD COLUMN no_backup_reason text NOT NULL DEFAULT '';
ALTER TABLE tree_migrations ADD COLUMN environment text NOT NULL DEFAULT 'production';
ALTER TABLE registry_migrations ADD COLUMN environment text NOT NULL DEFAULT 'production';

-- Access that was asked for to work on a change ends with the change.
ALTER TABLE rm_grants ADD COLUMN change_id uuid REFERENCES change_requests(id) ON DELETE SET NULL;

-- Where audit entries are sent, in order and at least once. last_seq is the last one delivered.
CREATE TABLE audit_streams (
  id              uuid PRIMARY KEY,
  tenant_id       uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  url             text NOT NULL,
  signing_ref     text NOT NULL DEFAULT '',
  auth_ref        text NOT NULL DEFAULT '',
  enabled         boolean NOT NULL DEFAULT true,
  last_seq        bigint NOT NULL,
  last_sent_at    timestamptz,
  last_error      text NOT NULL DEFAULT '',
  failures        int NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  created_by      text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['approval_stand_ins','emergency_members','emergency_access','maintenance_windows','audit_streams']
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
