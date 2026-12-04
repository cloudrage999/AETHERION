# ADR-0014: Opaque hashed session/API tokens and Argon2id passwords

- Status: Accepted
- Date: 2026-12-04

## Decision
- Local passwords use Argon2id (RFC 9106 parameters, per-user salt).
- Sessions and API tokens are random 256-bit opaque tokens with a readable prefix
  (`aes_` sessions, `aet_` API tokens); only their SHA-256 is stored. They are revocable,
  expire, and API tokens carry scopes.
- OIDC/SAML/LDAP federation (Keycloak as documented default) is the production path; local
  accounts remain for bootstrap and break-glass.

## Consequences
Immediate revocation without JWT denylists; one DB lookup per request (cacheable later).
