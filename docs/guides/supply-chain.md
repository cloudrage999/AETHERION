# Software supply chain

AETHERION tracks build artifacts by digest and collects the facts that decide whether an
artifact may run: an SBOM, known vulnerabilities, licenses, a signature and attestations.
`GET /artifacts/{id}/verify` combines them into one admission decision with a named reason
for every failed check.

AETHERION does not generate SBOMs or fetch advisory feeds itself. SBOMs come from a generator
such as Syft, and advisories are imported in OSV format. Both work the same way air-gapped.

## Artifacts and SBOMs

```sh
aeth artifact register registry.example/shop/api sha256:<digest>
syft registry.example/shop/api@sha256:<digest> -o cyclonedx-json > sbom.json
aeth artifact sbom <artifact-id> sbom.json
```

- Accepted formats: CycloneDX JSON (1.2 and later) and SPDX JSON (2.2 and later).
- The document is stored as a hashed `sbom` evidence bundle.
- Components are indexed by purl. Each new SBOM is diffed against the previous one
  (added, removed, version changes).
- `GET /supply-chain/where-used?q=log4j` finds every artifact whose latest SBOM contains a package.

## Vulnerabilities

```sh
aeth advisories import osv-export.json     # one OSV object, an array, or {"vulns": [...]}
aeth artifact vulns <artifact-id>
```

- **Matching.** Components are matched by the OSV ecosystem and package name derived from
  their purl, using OSV range semantics:
  - `introduced` and `fixed`/`limit` are exclusive;
  - `last_affected` is inclusive;
  - explicit `versions` lists are honoured.
- **Version ordering.** Ordering follows semver. Other ecosystems (PyPI epochs, Maven
  qualifiers, Debian revisions) are compared approximately.
- **Severity.** Taken from the advisory's GitHub rating when present. Otherwise the CVSS v3
  base score is computed from the vector.
- **Updates.** Re-importing an older copy of an advisory never overwrites a newer one.
- **Exceptions** (`POST /vulnerability-exceptions`):
  - accept a risk for at most 180 days, with a written reason;
  - are audited;
  - mark findings as excepted but never hide them.

## Signing and attestations

```sh
aeth artifact sign <artifact-id>
aeth artifact attest <artifact-id> https://slsa.dev/provenance/v1 provenance.json
aeth artifact verify-envelope envelope.json <org public key>   # offline
```

- **Signatures.** Made with the organization's ed25519 key, the same key that signs
  blueprints. The payload uses the cosign simple-signing format (identity plus manifest
  digest). Signatures are stored in AETHERION and are not pushed to an OCI registry.
- **Attestations.** in-toto Statement v1 inside a DSSE envelope, signed over the DSSE
  pre-authentication encoding. SLSA provenance v1 must include `buildDefinition.buildType`.
- **Imported envelopes.** External envelopes can be imported if they name the artifact's
  digest. They count as *verified* only when they verify with an organization key.
  Revoked keys never verify.
- **Offline verification.** Anyone can verify with the public key from `GET /signing-keys`,
  using `pkg/attest` or the CLI.

## Policy and admission

`PUT /supply-chain/policy` sets the following. The defaults apply until a policy is set:

| Setting | Default | Effect |
|---|---|---|
| `require_signature` | true | No valid org-key signature fails admission (otherwise warns) |
| `require_provenance` | false | No verified SLSA provenance fails admission (otherwise warns) |
| `require_sbom` | true | No SBOM fails admission |
| `block_severity` | critical | Open findings at or above this severity fail admission (`none` disables) |
| `license_allow` | [] | When set, licenses not on the list are denied |
| `license_deny` | AGPL-3.0-only, AGPL-3.0-or-later, SSPL-1.0 | Always denied |
| `unknown_license` | warn | Components without a declared license warn or fail |

License expressions support `AND`, `OR`, `WITH` and parentheses. `MIT OR GPL-3.0-only` is
allowed when either side is allowed.

`aeth artifact verify <id>` exits with status 1 when the artifact is not admitted, so it can
gate a pipeline.

## Permissions

| Permission | Who has it | What it allows |
|---|---|---|
| `supplychain:read` | All roles | View everything |
| `supplychain:write` | Operators and developers | Register artifacts, upload SBOMs, import advisories and envelopes |
| `supplychain:manage` | Admins | Sign, attest, set the policy, create exceptions |
