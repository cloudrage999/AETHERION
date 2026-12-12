-- Workload identity for execution-plane workers (CAP-SEC-019). Each cell has its own CA; the
-- private key is sealed with the platform master key. Workers enroll once with a single-use,
-- short-lived token and then hold short-lived client certificates that they renew over mTLS.
-- These are platform tables (no tenant), reached only through the system role.

CREATE TABLE workload_ca (
  cell_id     text PRIMARY KEY,
  cert_pem    text NOT NULL,
  key_nonce   bytea NOT NULL,
  key_sealed  bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE workers (
  id              text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9.-]{1,62}$'),
  cell_id         text NOT NULL,
  status          text NOT NULL CHECK (status IN ('active','revoked')),
  cert_serial     text,
  prev_serial     text,
  cert_not_after  timestamptz,
  enrolled_by     text NOT NULL,
  enrolled_at     timestamptz NOT NULL DEFAULT now(),
  renewed_at      timestamptz,
  last_seen_at    timestamptz,
  revoked_at      timestamptz,
  revoked_by      text
);

CREATE TABLE worker_enrollments (
  id          uuid PRIMARY KEY,
  cell_id     text NOT NULL,
  worker_id   text NOT NULL,
  token_hash  text NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE worker_events (
  id         bigserial PRIMARY KEY,
  worker_id  text NOT NULL,
  action     text NOT NULL,
  actor      text NOT NULL,
  detail     jsonb NOT NULL DEFAULT '{}',
  at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX worker_events_worker ON worker_events(worker_id, at DESC);

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE ON workload_ca, workers, worker_enrollments, worker_events TO aether_app;
    GRANT USAGE ON SEQUENCE worker_events_id_seq TO aether_app;
  END IF;
END $$;
