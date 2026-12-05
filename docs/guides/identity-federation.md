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
3. Configure the provider (needs `org:admin`):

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

People choose **Single sign-on** on the sign-in page and enter the organization's slug.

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

Every sign-in, successful or refused, is audited as `auth.sso_login`, with the reason for a
refusal.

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
- all their sessions are revoked;
- their API tokens for this organization are revoked.

The account itself is kept for the audit history. Reactivating the user restores the role
their groups give.

## Not supported yet

- SAML
- LDAP
- Enforcing single sign-on only, which would block password sign-in for members.
