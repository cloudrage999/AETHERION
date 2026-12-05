# Extension manifest (`aetherion.io/extension/v1`)

Every extension version is a manifest, a WebAssembly module and, optionally, a CycloneDX or SPDX
SBOM. The three are signed together and stored immutably: a published version can be yanked or
revoked, never changed.

```yaml
apiVersion: aetherion.io/extension/v1
name: acmecorp/labeler          # namespace/name, lowercase letters, digits and dashes
version: 1.1.0                  # semantic version
kind: function                  # the only kind today
description: Labels payloads and platform events.
license: Apache-2.0             # SPDX expression, checked against the organization's policy
homepage: https://example.com/labeler
events:                         # optional event triggers: exact types or prefixes ending in .*
  - incident.*
  - change.status_changed
webhook: true                   # accepts signed webhooks at /api/v1/hooks/extensions/{install}
dependencies:                   # other packages, by semver constraint (^ ~ ranges, x, ||)
  acmecorp/base: ^1.0.0
limits:
  memory_mb: 64                 # 16-256, default 64
  timeout_seconds: 5            # 1-60, default 10
  output_kb: 64                 # 1-1024, default 256
config:                         # values each installing organization provides
  prefix:
    type: string                # string | number | boolean
  token:
    type: string
    secret: true                # installs give a secret reference; the value reaches only the sandbox
    required: false
```

Unknown fields are rejected.

## What the platform signs and checks

The publisher signs this digest with an Ed25519 key registered on the namespace:

```
sha256( "aetherion-extension-v1\n" + hex(sha256(manifest)) + "\n" + hex(sha256(module)) + "\n" + hex(sha256(sbom)) + "\n" )
```

It is written as `sha256:<hex>`. `extsdk.Digest` and `extsdk.Sign` compute it, and `aeth ext publish` does it for you.

Publishing checks, in this order:

1. The manifest parses.
2. The module starts with `\0asm` and is at most 16 MiB.
3. The SBOM, if given, parses.
4. The caller owns the namespace.
5. The key belongs to that namespace and is not revoked.
6. The signature verifies.
7. A new package name does not imitate a visible package in another namespace.

## The program contract

The module is a WASI preview 1 program (`GOOS=wasip1 GOARCH=wasm`). It reads one JSON request from stdin:

```json
{"invocation_id": "…", "trigger": "manual|event|webhook", "trigger_ref": "…",
 "extension": {"name": "acmecorp/labeler", "version": "1.1.0"},
 "config": {"prefix": "x-", "token": "<resolved secret>"},
 "payload": {}}
```

It writes one JSON value to stdout and exits with status 0. Exiting with any other status fails the invocation. The platform keeps stderr as the invocation log, capped at 8 KiB, with secret values redacted.

For event triggers the payload is `{"event": {"id", "type", "occurred_at", "correlation_id"}, "payload": {...}}`.

Inside the sandbox there is:

- no file system
- no network
- no environment variables
- no host functions beyond WASI

Memory, run time and output are capped by `limits`.
