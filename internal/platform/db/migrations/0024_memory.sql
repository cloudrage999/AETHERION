-- Engineering memory (CAP-NEX-019/021/022/036/037, XPR-002/006, REL-002, RES-012, CMD-004):
-- decisions and lessons with time-aware links, a knowledge graph of typed links, a register of
-- known unknowns and evolution findings (SPOFs, duplicate tools, overprovisioning, legacy).

CREATE TABLE mem_decisions (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  number        int NOT NULL,
  title         text NOT NULL CHECK (length(title) BETWEEN 3 AND 200),
  status        text NOT NULL CHECK (status IN ('proposed','accepted','rejected','superseded','deprecated')),
  context       text NOT NULL DEFAULT '',
  decision      text NOT NULL DEFAULT '',
  consequences  text NOT NULL DEFAULT '',
  alternatives  jsonb NOT NULL DEFAULT '[]',
  constraints   jsonb NOT NULL DEFAULT '[]',
  tags          text[] NOT NULL DEFAULT '{}',
  review_at     timestamptz,
  superseded_by uuid REFERENCES mem_decisions(id) ON DELETE SET NULL,
  author        text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  decided_at    timestamptz,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, number)
);

CREATE TABLE mem_lessons (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  title       text NOT NULL CHECK (length(title) BETWEEN 3 AND 200),
  body        text NOT NULL DEFAULT '',
  source_kind text NOT NULL DEFAULT 'manual' CHECK (source_kind IN ('manual','postmortem','drill','change')),
  source_id   uuid,
  tags        text[] NOT NULL DEFAULT '{}',
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX mem_lessons_source ON mem_lessons(tenant_id, source_kind, source_id) WHERE source_id IS NOT NULL;

CREATE TABLE mem_links (
  id         uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id    text NOT NULL,
  from_kind  text NOT NULL,
  from_id    uuid NOT NULL,
  relation   text NOT NULL,
  to_kind    text NOT NULL,
  to_id      uuid NOT NULL,
  note       text NOT NULL DEFAULT '',
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, from_kind, from_id, relation, to_kind, to_id)
);
CREATE INDEX mem_links_to ON mem_links(tenant_id, to_kind, to_id);

CREATE TABLE mem_unknowns (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  fingerprint  text NOT NULL,
  kind         text NOT NULL,
  subject_kind text NOT NULL,
  subject_id   uuid,
  description  text NOT NULL,
  impact       text NOT NULL DEFAULT '',
  detected_by  text NOT NULL CHECK (detected_by IN ('auto','manual')),
  status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
  note         text NOT NULL DEFAULT '',
  first_seen   timestamptz NOT NULL DEFAULT now(),
  last_seen    timestamptz NOT NULL DEFAULT now(),
  resolved_at  timestamptz,
  UNIQUE (tenant_id, fingerprint)
);

CREATE TABLE mem_findings (
  id                uuid PRIMARY KEY,
  tenant_id         uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id           text NOT NULL,
  fingerprint       text NOT NULL,
  detector          text NOT NULL CHECK (detector IN ('spof','duplicate_tool','overprovisioned','legacy','unowned_critical')),
  subject_kind      text NOT NULL,
  subject_id        uuid,
  title             text NOT NULL,
  severity          text NOT NULL CHECK (severity IN ('low','medium','high')),
  detail            jsonb NOT NULL DEFAULT '{}',
  status            text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','resolved')),
  failure_mode      text NOT NULL DEFAULT '',
  detection         text NOT NULL DEFAULT '',
  degraded_behavior text NOT NULL DEFAULT '',
  recovery          text NOT NULL DEFAULT '',
  note              text NOT NULL DEFAULT '',
  first_seen        timestamptz NOT NULL DEFAULT now(),
  last_seen         timestamptz NOT NULL DEFAULT now(),
  resolved_at       timestamptz,
  UNIQUE (tenant_id, fingerprint)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['mem_decisions','mem_lessons','mem_links','mem_unknowns','mem_findings']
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
