# Releases of AETHERION itself: SBOM, vulnerability gate, signing

This page covers how AETHERION's own builds are checked and signed (CAP-REL-009). For checking
*your* artifacts with AETHERION, see [supply chain](supply-chain.md).

## On every push (`CI` workflow)

- Build, lint, unit and end-to-end tests with the race detector, the web console and the
  container images (jobs `go`, `web`, `playwright`, `images`, `live-targets`).
- **Vulnerability scan** (job `supply-chain`): `govulncheck` reports Go vulnerabilities that
  AETHERION's code can actually reach, and `npm audit --omit=dev --audit-level=high` checks the
  console's runtime packages. Either one fails the build.
- **SBOM**: `go run ./tools/sbomgen` writes a CycloneDX 1.6 SBOM, uploaded as the `sbom`
  artifact. It lists the Go modules compiled into `aetherd`, `aeth-worker` and `aeth` (from
  `go list -deps`, so test-only modules are left out, with go.sum hashes), the Go standard library
  version, and the console's runtime npm packages (dev tooling left out, with lockfile hashes and
  licenses). The test checks that AETHERION's own SBOM parser reads it.

## On a `v*` tag (`Release` workflow)

1. The same vulnerability gate. Nothing is built if it fails.
2. Binaries for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64, built
   with `-trimpath` and no build id, plus the web console as `aetherion-web.tar.gz`.
3. The SBOM, then `SHA256SUMS` over every file.
4. `SHA256SUMS` is signed keylessly with Sigstore cosign. The certificate names the release
   workflow at the tag, and the signature is in the public Rekor log. The workflow verifies its
   own signature before going on.
5. SLSA build provenance for every file and an SBOM attestation, both through GitHub artifact
   attestations.
6. Images `ghcr.io/<owner>/aetherd`, `aeth-worker` and `aeth` (amd64 and arm64) with BuildKit
   SBOM and provenance, signed by digest with cosign, and provenance pushed to the registry.
7. A GitHub release with all the files.

A manual run (`workflow_dispatch` with a version) builds and signs everything but pushes no
images and publishes no release, as a dry run.

## Verifying a download

```
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/cloudrage999/aetherion/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify aetherd-linux-amd64 --repo cloudrage999/aetherion
cosign verify ghcr.io/cloudrage999/aetherd:v1.0.0 \
  --certificate-identity-regexp '^https://github.com/cloudrage999/aetherion/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Air-gapped sites can verify the bundle offline: the `.sigstore.json` bundle carries the
certificate and the Rekor inclusion proof.

## What has not run yet

The `Release` workflow has not run: no tag has been pushed. The SBOM generator and the
`supply-chain` job's commands were checked in the development environment (`npm audit` found
nothing). `govulncheck` could not run there because its database host is blocked, so the first
CI run is the first scan. Signing uses GitHub's OIDC identity, which only exists on GitHub's
runners.
