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
| B9 | Approvals | Elevation via self-approval | Separation of duties: requester can never approve; approver needs `change:approve` | `internal/change` SoD test |

## Abuse cases tracked
1. A viewer calls a mutating endpoint → 403 and audit entry with `outcome=denied`.
2. A user of tenant A requests an entity ID of tenant B → 404 (no existence oracle).
3. An attacker edits an `audit_log` row → `aeth audit verify` reports the first broken link.
4. A requester approves their own change → 403 `separation_of_duties`.
5. A provider apply reports success but the target is unchanged → `verification_failed`.
6. Connection strings appear in logs → redaction; secrets are stored only as references.

## Known gaps (honest)
- Secret references currently resolve from environment variables or an encrypted local store; an
  OpenBao broker with short-lived credentials is planned.
- Workers use an API token; mTLS workload identity is planned.
- No sandbox runner yet; the only executing provider in the first slice performs read-only
  discovery and narrowly-scoped, parameterised DDL.
