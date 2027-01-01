# AETHERION Threat Model (v1)

Method: STRIDE per trust boundary. Review monthly and whenever a boundary changes. Every
mitigation should have an automated test; the "Test" column links the evidence or says `planned`.

## Assets
Tenant data and resource graph · infrastructure credentials (by reference) · audit log ·
evidence bundles · approval decisions · session/API tokens · platform releases.

## Trust boundaries

| # | Boundary | Key threats (STRIDE) | Mitigations | Test |
|---|----------|----------------------|-------------|------|
| B1 | Browser / API client → `aetherd` | Spoofing via stolen tokens; CSRF; injection; DoS | Opaque hashed tokens with expiry and revocation; bearer header (no ambient cookies for API); strict CORS; typed JSON decoding with size limits; per-IP and per-token rate limits; request IDs | `internal/api` tests (authn deny paths), rate-limit tests |
| B2 | Tenant ↔ tenant | Information disclosure; tampering across tenants | `tenant_id` on every row; tenant-scoped repositories; PostgreSQL RLS; IDs never trusted without tenant filter | `internal/api` cross-tenant tests |
| B3 | `aetherd` → `aeth-worker` | Compromised worker abusing control plane; elevation | Worker tokens scoped to `worker:*` only; workers claim jobs per pool; job inputs contain secret *references*; results are validated; workers cannot approve or change policy | worker scope tests |
| B4 | Worker → customer systems | Credential theft; lateral movement | Short-lived scoped credentials (planned broker); read-only discovery roles recommended; egress allowlists; no host mounts | planned |
| B5 | Repository / IaC / migration content | Malicious code execution | Never executed in control plane; sandboxed runners; plan review + policy before apply; no auto-apply from untrusted PRs | architecture lint |
| B6 | Provider plugins / extensions | Supply chain compromise; data theft | Signed packages, digest pinning, SBOM, permission manifest, out-of-process, quarantine/revocation | planned (Phase 13) |
| B7 | AI models / agent tools | Prompt injection; authority escalation | Model output is a proposal entering the change pipeline; every tool call re-authorized; agents cannot modify own scope/policy; kill switch | planned (Phase 12) |
| B8 | Platform integrity | Audit tampering; repudiation | Hash-chained audit with verification; evidence content addressing; signed releases (planned) | `internal/audit` tamper test |
| B9 | Approvals | Elevation via self-approval | Separation of duties: requester can never approve; approver needs `change:approve`. A stand-in cannot decide their own request nor that of the person they stand in for, and the two count once. Emergency access withholds members, tokens and policy, ends by itself and is reviewed by somebody else | `internal/change` SoD test, `TestStandInDecidesInPlaceOfAnApprover`, `TestEmergencyAccess` |
| B10 | Organization's identity provider (OIDC, SAML, LDAP, SCIM) → `aetherd` | Spoofing: the provider names a person who belongs to others; login CSRF; elevation through group mapping | A federated session acts only in the organization whose provider made it and never as platform administrator; an account that other organizations share is not renamed, disabled or re-enabled from one of them; a login is finished only in the browser that started it; only an owner chooses the provider | `TestFederatedSessionStaysInItsOrganization`, `TestOnlyOwnersChooseIdentityProvider` |
| B11 | Cell → global directory | A cell takes another cell's organization names; replayed report; copied token | Names stay with the cell that reports them, also while it is degraded; older reports are refused; tokens are per cell and can be replaced. A name nobody reports goes to the first cell that claims it | `TestGlobalDirectory`, `TestCellKeepsItsOrganizations` |
| B12 | Worker attempt → control plane | An attempt whose lease ended reports for a newer one, or works on beside it | Every call about a job names its attempt; a worker that cannot renew its lease stops the step | `TestLapsedAttemptCannotSpeak`, `TestStepStopsWhenLeaseCannotBeRenewed` |

## Abuse cases tracked
1. A viewer calls a mutating endpoint → 403 and audit entry with `outcome=denied`.
2. A user of tenant A requests an entity ID of tenant B → 404 (no existence oracle).
3. An attacker edits an `audit_log` row → `aeth audit verify` reports the first broken link. An
   attacker who cuts off its end → the check against the signed anchors reports them missing.
4. A requester approves their own change → 403 `separation_of_duties`.
5. A provider apply reports success but the target is unchanged → `verification_failed`.
6. Connection strings appear in logs → redaction; secrets are stored only as references.

## Known gaps (honest)
- Someone with write access to the database can rebuild the audit chain. Only an anchor kept
  elsewhere (an evidence vault, or a statement you publish) shows it, and only up to that anchor. An
  [audit stream](../guides/team-governance.md#sending-the-audit-log-to-another-system) keeps every entry elsewhere.
- The first cell to report an unused organization name gets it; the plane's administrator is not
  asked.
- Workers can still use a shared API token. Use certificates ([worker identity](../guides/worker-identity.md))
  wherever a worker runs outside the control plane's own network.
- The table above still says `planned` for B4, B6 and B7, which are partly built; see the guides on
  worker egress, extensions, and the AI gateway for what exists and what was tested.
