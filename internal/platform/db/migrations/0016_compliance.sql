-- Compliance: audit export and anchoring, audit/evidence retention with checkpoints and legal
-- hold, control assessments mapped to frameworks (CAP-SEC-010/011/020/026/027).

CREATE TABLE audit_anchors (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id       text NOT NULL,
  seq           bigint NOT NULL,
  entry_hash    text NOT NULL,
  statement     jsonb NOT NULL,
  key_id        text NOT NULL,
  signature     bytea NOT NULL,
  published_ref text NOT NULL DEFAULT '',
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_anchors_seq ON audit_anchors(tenant_id, seq DESC);

-- A checkpoint replaces a pruned audit prefix: verification of the remaining chain starts
-- from its entry_hash, and an anchor at or after up_to_seq attests the pruned history.
CREATE TABLE audit_checkpoints (
  tenant_id   uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id     text NOT NULL,
  up_to_seq   bigint NOT NULL,
  entry_hash  text NOT NULL,
  pruned      bigint NOT NULL,
  anchor_id   uuid NOT NULL REFERENCES audit_anchors(id),
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, up_to_seq)
);

CREATE TABLE compliance_settings (
  tenant_id       uuid PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id         text NOT NULL,
  audit_days      int NOT NULL CHECK (audit_days BETWEEN 90 AND 36500),
  evidence_days   int NOT NULL CHECK (evidence_days BETWEEN 30 AND 36500),
  legal_hold      boolean NOT NULL DEFAULT false,
  hold_reason     text NOT NULL DEFAULT '',
  updated_by      text NOT NULL,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  last_applied_at timestamptz,
  last_result     jsonb
);

CREATE TABLE compliance_assessments (
  id           uuid PRIMARY KEY,
  tenant_id    uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cell_id      text NOT NULL,
  results      jsonb NOT NULL,
  summary      jsonb NOT NULL,
  evidence_id  uuid REFERENCES evidence(id),
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX compliance_assessments_recent ON compliance_assessments(tenant_id, created_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['audit_anchors','audit_checkpoints','compliance_settings','compliance_assessments']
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
