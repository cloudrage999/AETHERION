# Compliance, audit export and retention

AETHERION checks its own records continuously and keeps an attestable audit trail.

Framework coverage shows where the platform produces **supporting evidence** for a requirement.
It is not a certification, and most requirements also need organizational controls.

## Controls and posture (CAP-SEC-020)

There are 20 automated controls. Each runs a deterministic check against recorded facts:

- **Audit:** the chain verifies, it was anchored in the last 7 days, and evidence blobs pass
  integrity checks.
- **Retention:** audit and evidence retention is decided, and inventory history retention is set
  per classification.
- **Identity:** an access review was completed in 90 days, tokens expire within 90 days, and no
  live credentials remain for removed accounts.
- **Change:** production changes were approved by someone other than the requester, and
  executed changes have verification evidence.
- **Resilience:** production databases have a verified backup from the last 7 days, and recent
  restore tests passed.
- **Assets and configuration:** production assets have owners, and governed resources have no
  drift.
- **Supply chain:** published blueprints are signed.
- **Incident response:** tier-1 services have an escalation path and SLOs, severe incidents have
  published postmortems, and no postmortem actions are overdue.
- **Secrets:** connection settings hold no inline credentials.

Each check returns `pass`, `fail`, `not_applicable` (nothing in scope) or `unknown` (the check
could not run). `GET /compliance/posture` evaluates them live.

## Assessments: point-in-time evidence (CAP-SEC-026)

`POST /compliance/assessments` (or `aeth compliance assess`) runs every control and stores the
results with a hashed `compliance_assessment` evidence bundle, including framework coverage.

- A control that newly fails raises a `compliance` alert through the normal routing rules.
  The alert resolves once the control passes again.
- A control that passed before and now fails is reported as a regression.
- Each organization is assessed automatically once a day (`AETHER_COMPLIANCE_TICK_SECONDS`
  sets how often the scheduler checks).

## Framework mappings (CAP-SEC-027)

Controls map to these frameworks:

- ISO/IEC 27001:2022 Annex A
- SOC 2 Trust Services Criteria
- NIST CSF 2.0
- NIST SP 800-53 Rev. 5
- CIS Controls v8
- SLSA 1.0 (blueprint signing only)
- OWASP SAMM 2.0

`GET /compliance/frameworks` lists each mapped requirement with the status of its controls. A
requirement is `fail` if any of its controls fails.

## Audit export and anchoring (CAP-SEC-010)

`aeth audit export FILE` downloads a JSON-lines export: every entry with its hashes, followed by
a manifest signed with the organization's ed25519 key. The manifest carries the public key.

The console does the same: **Audit Log**, **Export** saves a range of entries after checking that the
file arrived whole, and **Compliance**, **Audit & retention** signs an anchor, notes where a copy is kept
and downloads the statement.

`aeth audit verify-export FILE` needs no server. It re-hashes every entry and checks:

- the chain links between entries
- the digest of the entries
- the manifest signature

To check against a key you trust, compare it with `GET /signing-keys`.

`aeth audit anchor REF` signs the verified chain head. Publish the statement somewhere
AETHERION does not control, such as a ticket, a notary or a transparency log. Anyone holding it
can later prove whether history was rewritten. The signed statement is also saved as evidence,
so an organization with an [evidence vault](evidence-vault.md) gets a copy outside AETHERION's
database by itself.

To keep a copy elsewhere all the time, [send the log to another
system](team-governance.md#sending-the-audit-log-to-another-system).

`GET /audit/anchors/verify` re-checks every anchor against the chain. `missing` means that an
anchored entry is gone although retention did not remove it: somebody cut the log. Like
`mismatch` and `bad_signature` it makes the answer invalid. `pruned` is an entry that retention
removed behind a checkpoint. Entries added after the newest anchor are only protected by the chain
itself, which someone with write access to the database could rebuild, so anchor regularly.

## Retention and legal hold (CAP-SEC-011)

`PUT /compliance/retention` sets `audit_days` (at least 90) and `evidence_days` (at least 30).
Until you set it, everything is kept for seven years. Applying retention works as follows:

- **Audit entries** are pruned only up to the newest anchor older than the window. The pruned
  prefix is replaced by a checkpoint, so `GET /audit/verify` keeps verifying from the
  checkpoint and the anchor still attests the pruned history. With no anchor, nothing is pruned.
- **Evidence** older than the window is deleted, unless a record such as a change, incident,
  backup or assessment still references it. Blob files are removed only after the database
  commit.
- **A legal hold** (it needs a reason) blocks every deletion.
