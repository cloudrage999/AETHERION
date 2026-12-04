# Security Policy

AETHERION is a control plane for infrastructure, so security reports are our highest priority.

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability") on the repository. Include affected
version/commit, reproduction steps and impact. We aim to acknowledge within 3 working days.

## Supported versions

AETHERION is **pre-alpha**. Only the latest `main` receives fixes until v0.1.

## Design commitments

- Tamper-evident (hash-chained) audit log; we do not claim tamper-proof.
- Secrets are stored as references; credentials are never sent to the browser.
- Untrusted code (repositories, IaC, extensions, agent tools) never runs in the control plane.
- Signed releases, SBOM and provenance from the first public release.

The threat model lives in [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md).
