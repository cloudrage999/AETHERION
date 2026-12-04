-- Operations: services, on-call, alert routing, incidents, postmortems, runbooks, SLOs/SLAs
-- (CAP-OBS-001/003/004/005/006/007/008/009/010/011/012/013/014).

CREATE TABLE ops_services (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  title                text NOT NULL,
  tier                 int NOT NULL DEFAULT 3 CHECK (tier BETWEEN 1 AND 4),
  team                 text NOT NULL DEFAULT '',
  owner_id             uuid REFERENCES users(id) ON DELETE SET NULL,
  entity_id            uuid REFERENCES entities(id) ON DELETE SET NULL,
  escalation_policy_id uuid,
  sla_target           numeric(7,4) CHECK (sla_target IS NULL OR (sla_target > 0 AND sla_target < 100)),
  created_by           text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE ops_service_deps (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  service_id    uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  depends_on_id uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  note          text NOT NULL DEFAULT '',
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (service_id, depends_on_id),
  CHECK (service_id <> depends_on_id)
);

CREATE TABLE oncall_schedules (
  id             uuid PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id        text NOT NULL,
  name           text NOT NULL,
  rotation_hours int NOT NULL CHECK (rotation_hours BETWEEN 1 AND 2016),
  handoff_at     timestamptz NOT NULL,
  participants   uuid[] NOT NULL CHECK (cardinality(participants) BETWEEN 1 AND 100),
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE oncall_overrides (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  schedule_id uuid NOT NULL REFERENCES oncall_schedules(id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  starts_at   timestamptz NOT NULL,
  ends_at     timestamptz NOT NULL CHECK (ends_at > starts_at),
  reason      text NOT NULL DEFAULT '',
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX oncall_overrides_window ON oncall_overrides(schedule_id, starts_at, ends_at);

CREATE TABLE escalation_policies (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  name       text NOT NULL,
  levels     jsonb NOT NULL,
  repeats    int NOT NULL DEFAULT 0 CHECK (repeats BETWEEN 0 AND 5),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

ALTER TABLE ops_services ADD CONSTRAINT ops_services_escalation_fk
  FOREIGN KEY (escalation_policy_id) REFERENCES escalation_policies(id) ON DELETE SET NULL;

CREATE TABLE runbooks (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  name        text NOT NULL,
  version     int NOT NULL,
  title       text NOT NULL,
  description text NOT NULL DEFAULT '',
  steps       jsonb NOT NULL,
  service_id  uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  digest      text NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name, version)
);

CREATE TABLE alert_rules (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  name                 text NOT NULL,
  priority             int NOT NULL DEFAULT 100,
  match                jsonb NOT NULL DEFAULT '{}',
  service_id           uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  escalation_policy_id uuid REFERENCES escalation_policies(id) ON DELETE SET NULL,
  runbook_id           uuid REFERENCES runbooks(id) ON DELETE SET NULL,
  create_incident      boolean NOT NULL DEFAULT false,
  incident_severity    text CHECK (incident_severity IN ('sev1','sev2','sev3','sev4')),
  create_task          boolean NOT NULL DEFAULT false,
  suppress             boolean NOT NULL DEFAULT false,
  enabled              boolean NOT NULL DEFAULT true,
  created_by           text NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

CREATE TABLE incidents (
  id                   uuid PRIMARY KEY,
  tenant_id            uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id              text NOT NULL,
  number               int NOT NULL,
  title                text NOT NULL,
  severity             text NOT NULL CHECK (severity IN ('sev1','sev2','sev3','sev4')),
  status               text NOT NULL CHECK (status IN ('triggered','acknowledged','mitigated','resolved','closed')),
  impact               text NOT NULL DEFAULT 'degraded' CHECK (impact IN ('outage','degraded','none')),
  service_id           uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  commander_id         uuid REFERENCES users(id) ON DELETE SET NULL,
  escalation_policy_id uuid REFERENCES escalation_policies(id) ON DELETE SET NULL,
  escalation_level     int NOT NULL DEFAULT 0,
  escalation_round     int NOT NULL DEFAULT 0,
  next_escalation_at   timestamptz,
  summary              text NOT NULL DEFAULT '',
  created_by           text NOT NULL,
  started_at           timestamptz NOT NULL DEFAULT now(),
  acknowledged_at      timestamptz,
  mitigated_at         timestamptz,
  resolved_at          timestamptz,
  closed_at            timestamptz,
  evidence_id          uuid REFERENCES evidence(id),
  UNIQUE (tenant_id, number)
);
CREATE INDEX incidents_open ON incidents(tenant_id, status, started_at DESC);
CREATE INDEX incidents_escalation ON incidents(next_escalation_at) WHERE next_escalation_at IS NOT NULL;

CREATE TABLE alerts (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  fingerprint text NOT NULL,
  source      text NOT NULL,
  title       text NOT NULL,
  summary     text NOT NULL DEFAULT '',
  severity    text NOT NULL CHECK (severity IN ('critical','high','warning','info')),
  labels      jsonb NOT NULL DEFAULT '{}',
  status      text NOT NULL CHECK (status IN ('firing','resolved','suppressed')),
  service_id  uuid REFERENCES ops_services(id) ON DELETE SET NULL,
  rule_id     uuid REFERENCES alert_rules(id) ON DELETE SET NULL,
  incident_id uuid REFERENCES incidents(id) ON DELETE SET NULL,
  occurrences int NOT NULL DEFAULT 1,
  first_at    timestamptz NOT NULL DEFAULT now(),
  last_at     timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  acked_by    text
);
CREATE UNIQUE INDEX alerts_open_fingerprint ON alerts(tenant_id, fingerprint) WHERE status <> 'resolved';
CREATE INDEX alerts_recent ON alerts(tenant_id, last_at DESC);

CREATE TABLE incident_events (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  at          timestamptz NOT NULL DEFAULT clock_timestamp(),
  actor       text NOT NULL,
  kind        text NOT NULL,
  body        text NOT NULL DEFAULT '',
  data        jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX incident_events_by_incident ON incident_events(incident_id, at);

CREATE TABLE ops_tasks (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  incident_id  uuid REFERENCES incidents(id) ON DELETE SET NULL,
  alert_id     uuid REFERENCES alerts(id) ON DELETE SET NULL,
  title        text NOT NULL,
  description  text NOT NULL DEFAULT '',
  owner_id     uuid REFERENCES users(id) ON DELETE SET NULL,
  due_at       timestamptz,
  status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','done','wont_do')),
  source       text NOT NULL CHECK (source IN ('manual','postmortem','alert_rule')),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz
);
CREATE UNIQUE INDEX ops_tasks_alert ON ops_tasks(alert_id) WHERE alert_id IS NOT NULL;

CREATE TABLE postmortems (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  incident_id  uuid NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE CASCADE,
  status       text NOT NULL CHECK (status IN ('draft','in_review','published')),
  summary      text NOT NULL DEFAULT '',
  impact       text NOT NULL DEFAULT '',
  root_cause   text NOT NULL DEFAULT '',
  contributing jsonb NOT NULL DEFAULT '[]',
  lessons      text NOT NULL DEFAULT '',
  timeline     jsonb NOT NULL DEFAULT '[]',
  author       text NOT NULL,
  published_by text,
  published_at timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE runbook_executions (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  incident_id  uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  runbook_id   uuid NOT NULL REFERENCES runbooks(id),
  steps        jsonb NOT NULL,
  started_by   text NOT NULL,
  started_at   timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  UNIQUE (incident_id, runbook_id)
);

CREATE TABLE slos (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  service_id   uuid NOT NULL REFERENCES ops_services(id) ON DELETE CASCADE,
  name         text NOT NULL,
  sli          text NOT NULL,
  objective    numeric(7,4) NOT NULL CHECK (objective > 0 AND objective < 100),
  window_days  int NOT NULL DEFAULT 28 CHECK (window_days BETWEEN 1 AND 90),
  alerting     boolean NOT NULL DEFAULT true,
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (service_id, name)
);

CREATE TABLE slo_samples (
  tenant_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id   text NOT NULL,
  slo_id    uuid NOT NULL REFERENCES slos(id) ON DELETE CASCADE,
  at        timestamptz NOT NULL,
  good      bigint NOT NULL CHECK (good >= 0),
  total     bigint NOT NULL CHECK (total >= good),
  PRIMARY KEY (slo_id, at)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ops_services','ops_service_deps','oncall_schedules','oncall_overrides','escalation_policies','runbooks',
    'alert_rules','incidents','alerts','incident_events','ops_tasks','postmortems','runbook_executions','slos','slo_samples']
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
