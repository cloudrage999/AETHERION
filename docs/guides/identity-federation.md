# Identity federation: single sign-on and SCIM provisioning

An organization can connect its identity provider, such as Keycloak, Okta, Microsoft Entra
ID, Google, Authentik or ZITADEL. Once connected:

- People sign in with the provider through OpenID Connect.
- Their groups decide their role.
- SCIM 2.0 creates, updates and removes accounts as people join, move and leave.

## Single sign-on (OpenID Connect)

1. Register a confidential client in your provider. Set its redirect URI to the
   `callback_url` that `GET /api/v1/orgs/<org>/sso` returns, for example
   `https://aetherion.example.com/api/v1/auth/oidc/callback`. If AETHERION is behind a
   proxy, set `AETHER_PUBLIC_URL`.
2. Store the client secret (`aeth secrets put oidc-secret ...`, or use a `vault:` reference).
3. Configure the provider. Only an owner can, because whoever chooses the provider can have it
   say they are anyone in the organization:

```sh
curl -X PUT .../api/v1/orgs/acme/sso -d '{
  "issuer": "https://keycloak.example.com/realms/acme",
  "client_id": "aetherion",
  "client_secret_ref": "local:oidc-secret",
  "groups_claim": "groups",
  "group_roles": { "platform-admins": "admin", "sre": "operator", "devs": "developer", "change-board": "approver" },
  "default_role": "",
  "allowed_domains": ["example.com"],
  "jit": true }'
```

In the console, all of this is under **Settings**, **Single sign-on**: OpenID Connect, SAML, the
company directory and provisioning tokens. Administrators see it; only an owner changes the
providers. A client secret typed there is stored encrypted and never shown again.

People choose **Single sign-on** on the sign-in page, enter the organization's slug and pick how they
sign in: OpenID Connect, SAML or the company directory. A way that is not set up is explained there.

### How a sign-in works

The flow is the authorization code flow with PKCE (S256), plus a state value and a nonce:

- The state value is single-use and valid for 10 minutes.
- The ID token must be signed with RS256 or ES256 by a key in the provider's JWKS. When an
  unknown key appears, the keys are refreshed once, so key rotation keeps working.
  `none` and HMAC algorithms are refused.
- Issuer, audience, authorized party, expiry and nonce are all checked.
- An email claim is required. When the provider says `email_verified: false`, the sign-in
  is refused, as it is for an email outside `allowed_domains`.
- Groups come from `groups_claim`. Keycloak group paths such as `/platform/admins` match
  both the full path and the last segment (`admins`).
- The role is the most privileged mapped group: admin, then operator, approver, developer,
  auditor and viewer. Without a match the user gets `default_role`. When `default_role` is
  empty, they are refused.
- Owners are never demoted, and federation never grants the owner role.
- When no group mapping is configured, an existing member keeps the role set in AETHERION.
- With `jit: false`, only people who already have an account and a membership can sign in.
- The browser receives a one-time code that expires after 2 minutes, never a session token
  in the URL. The console exchanges the code at `POST /api/v1/auth/oidc/exchange`.

- Only the browser that started the sign-in can finish it. A one-time code opened in another
  browser is refused.

Every sign-in, successful or refused, is audited as `auth.sso_login`, with the reason for a
refusal.

### What a federated sign-in is good for

Accounts are shared by all organizations of an installation, and each organization chooses its
own provider. So a sign-in through an organization's OpenID Connect, SAML or LDAP provider is
good for **that organization only**:

- Other organizations answer as if the person were not a member. Someone who belongs to two
  organizations signs in to each.
- It never carries platform administrator rights, even for a platform administrator. Those need
  the account's password.
- It cannot create an organization, and shows and ends only the sign-ins of the same provider.
- LDAP checks a password only, so an organization that requires a second factor asks for one on
  top. OpenID Connect and SAML providers are trusted to do that themselves.

## SCIM 2.0 provisioning

Create a token and give it, with the base URL, to your provider:

```sh
curl -X POST .../api/v1/orgs/acme/scim-tokens -d '{"name":"okta"}'
# {"token":"aesc_...","scim_base_url":"https://aetherion.example.com/scim/v2/acme"}
```

| Endpoint | Supported |
|---|---|
| `GET /ServiceProviderConfig`, `GET /ResourceTypes` | yes |
| `GET/POST /Users`, `GET/PUT/PATCH/DELETE /Users/{id}` | filters `userName`, `externalId`, `emails.value`, `displayName` with `eq` |
| `GET/POST /Groups`, `GET/PUT/PATCH/DELETE /Groups/{id}` | member add, remove (`members[value eq "id"]`) and replace; `excludedAttributes=members` |
| Bulk, sorting, ETags, password changes | no |

PATCH accepts both Okta-style value objects and Entra-style paths, including `"False"` sent
as a string.

Roles come from the same `group_roles` mapping as single sign-on, through SCIM groups. When
single sign-on is not configured, provisioned users get `viewer`.

When a user is deactivated (`active: false`) or deleted, the following happens at once:

- their membership and project memberships are removed;
- their sessions are revoked: all of them when the account belongs to this organization alone,
  otherwise those that this organization's provider signed in;
- their API tokens for this organization are revoked.

An account belongs to an organization alone when it has no password, is no platform administrator,
and no other organization has it as a member or provisions it. Only then does provisioning change
its name or enable it again.

The account itself is kept for the audit history. Reactivating the user restores the role
their groups give.

## Not supported yet

- Enforcing single sign-on only, which would block password sign-in for members.

## LDAP directories (CAP-TEN-010, CAP-INT-004)

People can also sign in with their directory credentials:

```bash
curl -X PUT $AETH_URL/api/v1/orgs/acme/ldap -H "Authorization: Bearer $ADMIN" -d '{
  "url": "ldaps://ldap.example.com", "bind_dn": "cn=aetherion,ou=system,dc=example,dc=com",
  "bind_password_ref": "vault:kv/ldap#password", "user_base_dn": "ou=people,dc=example,dc=com",
  "group_base_dn": "ou=groups,dc=example,dc=com",
  "group_roles": {"platform-ops": "operator", "developers": "developer"}}'
curl -X POST $AETH_URL/api/v1/auth/ldap/acme/login -d '{"username": "alice", "password": "…"}'
```

- **Transport:** `ldaps://`, or `ldap://` with `start_tls`; plain LDAP is accepted only to a
  loopback address. A custom `ca_cert` can be given.
- **Lookup:** a read-only service account searches `user_base_dn` with `user_filter` (default
  matches `uid` or `mail`; `{login}` is escaped). Exactly one entry must match; ambiguous logins
  are refused. AETHERION then binds as that entry with the password; empty passwords never reach
  the directory, so an anonymous bind cannot pass for a login.
- **Groups and roles:** groups come from `memberOf` and from a search under `group_base_dn`
  (`groupOfNames`, `groupOfUniqueNames`, `posixGroup` by default). Both the group DN and its `cn`
  can be mapped. The most privileged mapped role wins; `owner` can never be granted by a
  directory, and an existing owner is never demoted. Without a mapped group or `default_role`,
  sign-in is refused. The role is re-evaluated on every sign-in.
- **Accounts:** users are created just in time unless `jit` is false.
- **Abuse:** five failed attempts for one login within 15 minutes lock that login for the rest
  of the window (per control-plane node). Every success and refusal is audited without passwords.
- The console's **Check a person** does the same as
  `POST /orgs/{org}/ldap/test {"login": "alice"}` shows the entry, its groups and the mapped role
  without a password.

Tested against OpenLDAP slapd (`internal/api/ldap_e2e_test.go#TestLDAPLogin`). Users who never
sign in are not synchronised from the directory; use SCIM for provisioning.

## Migrating access from a directory

`POST /api/v1/orgs/{org}/ldap/migrate` (organization admins) moves a whole directory's access
into the organization at once instead of person by person at first sign-in (CAP-MIG-028). It
reads every entry the sign-in filter matches (with `{login}` as a wildcard, at most 5,000),
resolves groups and roles exactly as sign-in does, and compares them with current members.

```json
{"dry_run": true, "remove_unmatched": false}
```

`dry_run` defaults to `true`. Each entry gets an action:

| Action | Meaning |
|---|---|
| `create` | Not a member yet: an account without a password is provisioned and the mapped role granted; the person signs in through the directory |
| `update_role` | A member whose role differs from what their groups map to |
| `unchanged` | Already right |
| `owner_kept` | An owner; never demoted by the directory |
| `no_access` | No mapped group and no default role |
| `ambiguous` | Several directory entries share the email; nothing is done |
| `no_email` | The entry has no email attribute |
| `not_in_directory` | A member the directory does not list, kept |
| `removed` | Such a member removed because `remove_unmatched` was set (never an owner or the caller) |

In the console, **Bring in everyone** shows this plan first. The directory is
read again when you apply, and the result shows what was changed.

Applying writes one audit entry per change and a summary (`identity.directory_migrated`). Run it
again at any time; it only changes what differs. Limits: LDAP directories only (OIDC and SAML
providers have no listing API, so their users still arrive at sign-in or through SCIM);
sessions of removed members are not revoked by the migration.
