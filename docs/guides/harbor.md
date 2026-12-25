# Harbor

The `harbor` provider (CAP-INT-030) connects to a Harbor registry's REST API (v2.0) with a
user and its password, or a robot account and its secret, stored as a secret reference.

| Config | Meaning |
|---|---|
| `url` | Harbor base URL, such as `https://harbor.example` |
| `user` | `admin`, another user, or a robot account (`robot$aetherion`) |
| `projects` | Optional: discover only these projects |
| `allow_http` | Required for a plain-HTTP Harbor (credentials travel unencrypted) |

## Discovery

- `harbor.registry`: version, authentication mode and external URL.
- `harbor.project`: visibility, scan on push, the vulnerable-pull block and its severity,
  whether it is a proxy cache, its storage quota and usage, and its repository count.
- `harbor.repository`: artifact and pull counts, and up to 50 artifacts with digest, tags,
  size, push time and the scan severity when Harbor has a scanner (the worst severity is in the
  repository's observed state).
- `harbor.robot`: name, level, permission scopes, expiry, and whether it is disabled or
  expired. Robot secrets are never read.

Listing robot accounts needs an administrator; with less, discovery warns and goes on.

## Operations

| Operation | Risk | What it does |
|---|---|---|
| `harbor.create_project` | low | Creates a project with `public`, `auto_scan`, `prevent_vulnerable`, `severity` and `storage_limit_gb` (-1 is unlimited). Existing with the same settings is a no-op; with other settings it is refused |
| `harbor.set_project_policy` | medium | Changes only the given settings. The plan records the previous values and warns when it makes a project public |
| `harbor.delete_project` | high, destructive | Deletes a project only when it holds no repositories; images are never deleted |

Each change is verified by reading the project and its quota back.

## Limits

- Replication, retention and immutability rules, proxy caches, members and robot account
  creation are not managed.
- Discovery reads the first 100 projects, 100 repositories per project and 50 artifacts per
  repository.
- Tested against Harbor 2.12.2 with database authentication and without a scanner
  (`TestLiveHarbor`, which pushes a real image through Harbor's registry). OIDC and LDAP
  authentication modes and scan results are untested.

Start the test server with `bash scripts/test-targets.sh harbor`: `goharbor/prepare` renders
the Compose project from `scripts/targets/harbor/harbor.yml` and it is published on
127.0.0.1:8090.
