-- A second factor for people who sign in with a password here or in a directory.
CREATE TABLE user_second_factors (
  user_id      uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  nonce        bytea NOT NULL,
  secret_ct    bytea NOT NULL,            -- sealed with the master key, bound to the user
  created_at   timestamptz NOT NULL DEFAULT now(),
  confirmed_at timestamptz,               -- null until a first code was entered
  last_step    bigint NOT NULL DEFAULT 0  -- a code is accepted once
);
CREATE TABLE user_recovery_codes (
  user_id   uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash bytea NOT NULL,
  used_at   timestamptz,
  PRIMARY KEY (user_id, code_hash)
);
-- How a session was signed in. sso_tenant_id is the organization whose identity provider vouched.
ALTER TABLE sessions ADD COLUMN second_factor boolean NOT NULL DEFAULT false;
ALTER TABLE sessions ADD COLUMN sso_tenant_id uuid;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aether_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON user_second_factors, user_recovery_codes TO aether_app;
  END IF;
END $$;
