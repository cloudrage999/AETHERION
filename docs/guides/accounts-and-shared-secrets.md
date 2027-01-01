# Accounts and shared secrets

## Secret references

| Reference | Store | Who may use it |
|---|---|---|
| `local:<name>` | Encrypted in the platform database, bound to one organization | That organization |
| `env:AETHER_SECRET_<NAME>` | Environment of the control plane | Organizations with a grant |
| `vault:<mount>/<path>#<field>` | The installation's OpenBao or Vault | Organizations with a grant |
| `plugin:<name>:<path>` | An operator-installed secret-store plugin | Organizations with a grant |

The last three read stores that belong to the installation and may hold credentials of several
organizations. Every use is checked against `secret_ref_grants` in one place, `secrets.Resolve`, so
no feature can skip it. Without a grant the answer is `403 secret_ref_not_granted` when a connection
is made, or a failed job that says so.

A platform administrator manages grants under Settings, Platform, or through
`/api/v1/platform/secret-grants`. A grant is one exact reference or a prefix ending in `*`, such as
`vault:secret/acme/*`. End prefixes with a separator: `vault:secret/acme*` also matches `acme2`.
Granting and withdrawing are in the organization's audit log.

- The organization made at bootstrap belongs to the operator and starts with every shared reference.
- Other organizations start with none.
- **Upgrading**: organizations owned by a platform administrator keep everything. Others keep
  exactly the references they use at that moment. Review the list once after upgrading, because a
  reference that should never have been used is kept too.

## Owners

Only an owner can make, change or remove an owner, and the last owner cannot be removed. This holds
for every way to change members. Directory and SCIM provisioning never touch owners.

## Passwords and sign-in

`POST /api/v1/auth/password` (Settings, Password and sessions) changes your own password. It needs
the current one, ends your other sessions and is audited. API tokens keep working.

After five failed attempts for one account from one address, the next attempt is delayed by 2
seconds, doubling up to 15 minutes, with `429` and `Retry-After`. After fifty failures from anywhere
the account is delayed by up to a minute, so a stranger cannot lock the owner out for long. Unknown
accounts behave the same, and the correct password does not skip a delay. Counts are kept as hashes
and forgotten after a day.

## Two-factor sign-in

Anyone who signs in with a password, here or in an LDAP directory, can add a second factor under
Settings, Sign-in and sessions: a six-digit code from an authenticator app (TOTP, RFC 6238). Setting it
up asks for the password again, ends the other sessions and shows ten recovery codes once. Each code of
either kind works once. Wrong codes are delayed like wrong passwords.

- Sign-in without the code answers `401 second_factor_needed`, only after a correct password.
  `aeth login` asks for it, or takes it from `AETH_CODE`.
- **Requiring it**: an admin turns on "Members need two-factor sign-in" under Settings, Organisation
  (`require_second_factor`), after setting up their own. Sessions without it get
  `403 second_factor_required` in that organization and are led through the set-up.
  A sign-in through that organization's own single sign-on counts, because its provider decides how
  people sign in. Another organization's provider does not count.
- **Not covered**: API tokens and service accounts keep working without a code. Platform
  administration is not tied to an organization, so platform administrators should set it up
  themselves. Single sign-on does not ask for the code kept here.
- **Lost phone**: use a recovery code. Without one, a platform administrator removes the second factor under
  Settings, Platform, with a reason. If the only platform administrator is locked out, whoever runs the
  installation uses `aetherd reset-second-factor <email>` with the configuration of the control
  plane. All of it is in the audit log.

Secrets are sealed with the master key and recovery codes are stored as hashes. Replacing the master key
without re-sealing makes existing second factors unusable. Passkeys are not available yet.

## Resources left by a failed environment

A resource can exist although its change failed: verification failed, the worker vanished or the step
stopped half way. Teardown now runs the removal step for such resources too. Resources whose apply
step never ran are skipped. Environments torn down before this was handled are listed under orphans as
`failed_apply`.

Tests: `internal/api/secondfactor_e2e_test.go`, `internal/identity/secondfactor_test.go`,
`internal/api/accounts_integrity_e2e_test.go`, `internal/secrets/grants_test.go`.
