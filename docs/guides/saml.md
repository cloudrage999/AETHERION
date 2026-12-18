# SAML 2.0 single sign-on

AETHERION is a SAML 2.0 **service provider** for each organization (CAP-TEN-009, CAP-INT-003).
It works with any IdP that publishes standard metadata (Okta, Entra ID, ADFS, Keycloak,
Shibboleth, PingFederate, Google Workspace) and sits alongside OIDC and LDAP sign-in.

## Set it up

1. Read the service provider endpoints (org admin):
   `GET /api/v1/orgs/{org}/sso/saml` → `service_provider.entity_id` (also the metadata URL)
   and `service_provider.acs_url`. Or give the IdP the metadata URL directly:
   `/api/v1/auth/saml/{org}/metadata`.
2. Register AETHERION in the IdP with that entity ID and ACS URL (HTTP-POST binding),
   NameID format email address, and release the user's email, display name and groups.
3. Paste the IdP's metadata XML:

```json
PUT /api/v1/orgs/acme/sso/saml
{
  "idp_metadata": "<EntityDescriptor ...>...</EntityDescriptor>",
  "email_attribute": "mail",
  "name_attribute": "cn",
  "groups_attribute": "groups",
  "group_roles": {"platform-admins": "admin", "devs": "developer"},
  "default_role": "",
  "allowed_domains": ["example.com"],
  "jit": true
}
```

Attributes match by `Name` or `FriendlyName`. If no email attribute is sent, an
email-format NameID is used. Users sign in at `/api/v1/auth/saml/{org}/start?redirect=/path`.
The browser comes back to the console with a one-time code, exchanged at
`POST /api/v1/auth/oidc/exchange` exactly like OIDC.

## What is checked

- The metadata is pasted, never fetched by the control plane, and must contain a signing
  certificate and an HTTP-Redirect SSO endpoint.
- The Response or Assertion must be signed by a certificate in that metadata. SHA-1
  signatures are refused.
- The response must answer an AuthnRequest this organization issued in the last 10 minutes.
  The RelayState is single-use, and IdP-initiated (unsolicited) responses are refused.
- Destination, audience, recipient and validity window are checked.
- Assertion IDs are recorded in PostgreSQL, so a captured response cannot be replayed,
  even on another replica.
- The same admission rules as OIDC apply: the domain allow-list, group-to-role mapping
  (the most privileged mapped role wins), JIT provisioning, and owners are never demoted.
  Every success and refusal is audited as `auth.sso_login` with target `idp:saml`.

## Not supported

IdP-initiated sign-in, encrypted assertions, signed AuthnRequests, artifact binding and
single logout.

## Tested

`internal/api/saml_e2e_test.go` runs the full browser flow against a real SAML IdP
implementation (crewjam/saml `IdentityProvider`). It covers JIT creation, role sync, and
refusal of:

- a re-used RelayState
- a forged RelayState
- an unsolicited response
- a response signed by an IdP that is not configured
- an assertion tampered with after signing
- an unmapped group
- a disallowed domain
