# Offline signed updates and air-gapped installs

`aeth offline` builds, verifies and applies signed update bundles without a control plane or
network access (CAP-ADM-006), and pushes the bundle's container images into a registry inside
the air gap (CAP-DPL-006).

## What a bundle is

A tar file. The first entry is `manifest.json`, the second `manifest.sig`: an Ed25519
signature over the manifest. The manifest lists every payload entry with its SHA-256, size and
mode, and every image with its reference and the manifest digest that will be pushed.

`verify` and `apply` check, in this order, and stop at the first failure:

1. The signature, against the trusted public keys you pass with `--trust` (several keys in one
   PEM file are allowed, for key rotation).
2. The version policy: a bundle older than or equal to the installed version is refused unless
   `--allow-downgrade` is given; `min_from_version` refuses upgrades that skip a required
   intermediate release.
3. Every payload entry. Unlisted, missing, duplicated or modified entries fail the bundle, and
   image blobs are checked against their OCI digests.

Nothing is written until all checks pass.

## Signing keys

```sh
aeth offline keygen --out release          # release.key (0600, keep offline) and release.pub
```

The key id printed is the first 16 hex characters of the SHA-256 of the public key.

## Building

```sh
docker save aetherion/aetherd:1.4.0 -o aetherd.tar
aeth offline build --version 1.4.0 --min-from 1.3.0 --key release.key --out aetherion-1.4.0.bundle \
  --bin bin/aetherd,bin/aeth-worker,bin/aeth \
  --chart dist/aetherion-1.4.0.tgz \
  --image aetherion/aetherd:1.4.0=aetherd.tar
```

`--image` accepts `docker save` archives and OCI layout tars. For a multi-platform index the
manifest for the running architecture (linux) is chosen; the bundle stores only the blobs it needs.

## Applying

```sh
aeth offline verify aetherion-1.4.0.bundle --trust release.pub --installed 1.3.0
AETH_REGISTRY_PASSWORD=... aeth offline apply aetherion-1.4.0.bundle --trust release.pub \
  --dir /opt/aetherion --registry https://registry.internal:5000 --registry-user deploy
```

`apply` unpacks into `DIR/releases/.staging-*`, pushes the images (if `--registry` is given),
renames the staging directory to `DIR/releases/<version>` and switches the `DIR/current`
symlink atomically. After each pushed manifest it reads `Docker-Content-Digest` back from the
registry and fails if it differs from the signed digest. The registry password is read only
from the environment and never printed.

Restart the services to run the new release. Roll back by switching the symlink:

```sh
aeth offline rollback --dir /opt/aetherion --to 1.3.0
aeth offline status --dir /opt/aetherion
```

Rollback restores binaries and charts. It does not reverse database migrations; take a backup
before an upgrade that carries migrations.

To have the update approved, checked and recorded in AETHERION, see
[controlled updates](controlled-updates.md).

## Air-gapped Kubernetes

After `apply --registry`, point the chart at the local registry and pin images by the digests
the bundle signed (shown by `aeth offline verify`):

```yaml
global:
  imageRegistry: registry.internal:5000
image:
  aetherd: {digest: "sha256:..."}
  worker: {digest: "sha256:..."}
```

`global.imageRegistry` also prefixes the bundled PostgreSQL image. A digest wins over a tag.

## Evidence

- `pkg/offline/offline_test.go#TestVerifyRejects`: bad signature, untrusted key, tampered,
  unlisted and missing entries, downgrade and `min_from_version`.
- `#TestApplyAndRollback`: staging, atomic switch, re-apply refused, rollback.
- `#TestLiveImagePush`: a real image pushed to a live registry and pulled back by digest
  with Docker.
- `deploy/helm/chart_test.go#TestChartRenders`: registry prefix and digest pinning.

Not covered: signing with a hardware key, and delta bundles (each bundle is complete).
