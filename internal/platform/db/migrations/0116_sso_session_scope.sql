-- A sign-in through an organization's identity provider or directory is good for that
-- organization only. Sessions from before this version do not always say where they came from
-- (LDAP sign-ins were not marked), so everybody signs in once more.
ALTER TABLE sessions ADD COLUMN directory boolean NOT NULL DEFAULT false;
UPDATE sessions SET revoked_at=now(), revoked_by='system', revoke_reason='upgrade: sign-in rules changed' WHERE revoked_at IS NULL;

-- The browser that starts a sign-in is the one that has to finish it.
DELETE FROM idp_states;
DELETE FROM saml_requests;
DELETE FROM idp_codes WHERE used_at IS NULL;
ALTER TABLE idp_states ADD COLUMN browser_hash bytea NOT NULL;
ALTER TABLE saml_requests ADD COLUMN browser_hash bytea NOT NULL;
ALTER TABLE idp_codes ADD COLUMN browser_hash bytea NOT NULL DEFAULT '';
ALTER TABLE idp_codes ALTER COLUMN browser_hash DROP DEFAULT;
