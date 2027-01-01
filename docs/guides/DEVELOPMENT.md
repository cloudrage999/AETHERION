# Development guide

## Prerequisites

| Tool | Version | Used for |
|---|---|---|
| Go | 1.26+ | control plane, worker, CLI, tools |
| Node.js | 22+ | web console |
| PostgreSQL | 16 or 17 | system of record (and as a discovery target) |
| Docker (optional) | 24+ | container images and the Compose stack |
| GNU make | any | task runner |

## Run it locally

```bash
createdb aetherion_dev          # or: psql -c 'CREATE DATABASE aetherion_dev'
make web                        # build the console once (served by aetherd)
make dev                        # aetherd on :8080 + one worker, demo data seeded
```

Open http://localhost:8080 and sign in with the credentials `make dev` prints.
The demo seed creates a **simulated** connection (clearly labelled) so the
whole pipeline can be explored without real infrastructure.

For console work with hot reload, keep `make dev` running and in a second
terminal run `make dev-web`, then open http://localhost:5173 (Vite proxies
`/api` to `:8080`).

### Environment

`scripts/dev.sh` sets development-only defaults. Every setting is an
`AETHER_*` variable; see `internal/platform/config/config.go` for the full
list. The important ones:

| Variable | Purpose |
|---|---|
| `AETHER_DATABASE_URL` | PostgreSQL URL. If the role is a superuser, tenant transactions drop to `aether_app` so RLS still applies. |
| `AETHER_MASTER_KEY` | 64 hex chars. Encrypts the local secret store (AES-256-GCM). |
| `AETHER_WORKER_TOKEN` | ≥32 chars. Shared by aetherd and workers for the worker API. |
| `AETHER_BOOTSTRAP_ADMIN_EMAIL` / `_PASSWORD` | First platform admin, created on an empty database. |
| `AETHER_DEMO_SEED` | `true` seeds the simulated demo connection and a project. |
| `AETHER_ALLOW_NEWER_DATABASE` | `true` starts although a newer version migrated the database. Meant for emergencies. |
| `AETHER_RATE_LIMIT_PER_MIN` | Requests a minute per accepted session or token, and per address for everyone else (600). Per replica. |
| `AETHER_MAX_IN_FLIGHT` | Requests handled at once before new ones get 503 (512). |
| `AETHER_DB_MAX_CONNS` | Database connections of one replica (20). One organization can hold three quarters of them; more of its requests wait up to 5 seconds and then get 429. A single statement of a request ends after 30 seconds. |
| `AETHER_WEB_DIR` | Directory of the built console (`web/dist`). |
| `AETHER_BLOB_DIR` | Evidence blob store directory. |

## Tests

```bash
make test                       # Go unit tests + web unit tests
make test-e2e                   # everything, against PostgreSQL, with -race
make check                      # all static checks + unit tests (what CI runs, minus e2e)
```

`make test-e2e` uses `TEST_DB` (default
`postgres://postgres:postgres@localhost:5432/aether_test`). Each test package
creates its own database next to it (`aether_test_api`, `aether_test_workflow`)
and **drops it on the next run**. Never point it at a database you care about.

The end-to-end suite (`internal/api/e2e_test.go`) boots the real HTTP server
and a real worker, discovers a real PostgreSQL target, plans and applies
changes, checks approval and separation of duties, verifies evidence and the
audit chain, and proves tenant isolation under RLS.

## Static checks

| Command | What it enforces |
|---|---|
| `make fmt` | gofmt |
| `make vet` | go vet |
| `make archlint` | module boundaries (see [MODULES.md](../architecture/MODULES.md)) |
| `make catalog` | catalog schema and rules, and that **no capability was deleted** relative to `BASE_REF` |
| `cd web && npm run typecheck` | TypeScript strict mode |

## Working with the capability catalog

`catalog/capabilities.yaml` is the source of truth for what AETHERION is meant
to do and how far each capability has come.

1. Never delete an entry. To stop work on one, set `status: deprecated` and a `reason`.
2. Moving a capability past `planned` requires `evidence:` pointing at tests,
   for example `internal/api/e2e_test.go#TestVerticalSlice`.
3. Name the test itself (`file_test.go#TestName`). What it runs against is worked out from its
   source and shown next to the status; a status above what the tests reach fails CI (ADR-0013).
4. Run `make catalog-docs` to regenerate `catalog/verification.json`, `docs/CAPABILITY_CATALOG.md` and
   `docs/TRACEABILITY.md`. CI fails if they drift.

## Adding a provider

1. Implement `pkg/provider.Provider` in `providers/<name>/`. Import only
   `pkg/provider` and third-party libraries (archlint enforces this).
2. Describe every operation honestly: support level, destructiveness, base
   risk, idempotency, whether the plan is exact, and how to roll back.
3. `Verify` must re-observe the target independently of `Apply`'s output.
4. Register it in `internal/providers/registry.go`.
5. If it does not touch a real system, set `Simulated: true`. The UI, API,
   evidence and audit will label it everywhere.

## Commit and branch conventions

Conventional commits (`feat(scope): …`, `fix`, `refactor`, `docs`, `build`,
`test`), signed off (`git commit -s`). Work on `feat/*` branches and merge to
`main` with `--no-ff` so each feature stays visible in history. See
[CONTRIBUTING.md](../../CONTRIBUTING.md).

## Containers

```bash
cp deploy/compose/.env.example deploy/compose/.env   # fill in real values
make compose-up                                      # postgres + aetherd + 2 workers
```

Images are distroless and run as non-root. The worker image contains no
control-plane database code.

## Live provider targets

The Kubernetes, SSH and OpenTofu providers are tested against real targets. Start them with
Docker and export what the tests need:

```sh
eval "$(scripts/test-targets.sh up)"     # k3s :6443, OpenSSH :2222, data stores and brokers on their default ports
export AETHER_TOFU_BIN=$(command -v tofu)
go test ./providers/... && go test -run TestLiveInfrastructure ./internal/api
scripts/test-targets.sh down
```

Without these variables the live tests skip, and `docs/TEST_DISCLOSURE.md` says so.
