# Repository initialization

`POST /api/v1/orgs/{org}/repository-inits` (`delivery:write`) creates the first commit of a new
repository on a Git server connection (Gitea, Forgejo, GitLab, GitHub and others over HTTPS):

```json
{"connection_id": "<git connection>", "repository": "team/checkout-api", "language": "go",
 "description": "Checkout API.", "ci": "github_actions", "security": true,
 "owners": ["@team/payments"], "image": "registry.example.com/team/checkout-api"}
```

| language | skeleton | tests |
|---|---|---|
| `go` | `net/http` service with `/healthz` | `main_test.go` (httptest) |
| `python` | standard-library HTTP service | `tests/test_health.py` (pytest, pinned) |
| `node` | `node:http` service | `test/health.test.js` (Vitest, pinned) |
| `generic` | — | `tests/smoke.sh` |

Every repository also gets a `Makefile` (`build`, `test`), a `Dockerfile` (non-root), `.gitignore`,
`.editorconfig`, a README, optional `CODEOWNERS`, and a CI configuration for GitHub Actions or
GitLab CI. The CI builds the project, runs the tests with JUnit output and reports them, the
artifact and its signature to AETHERION. With `security`, it also runs secret scanning (Gitleaks),
generates an SBOM (Syft) and runs a vulnerability scan (Grype).

`POST .../repository-inits/preview` returns the files without pushing anything.

The control plane only generates text. A worker pushes the commit, and only to a repository
with no refs. A repository with history is refused, so nothing is ever overwritten. The pushed
branch is read back and must point at the new commit.

Tested in `internal/api/repoinit_e2e_test.go` against a real Gitea. The test clones the pushed
repository back and runs its generated Go tests.

## Choosing a stack

`GET /orgs/{org}/stack-profiles` lists the supported stacks: language, runtime, framework,
tests, database, image, what each is good for and its trade-offs.

`POST /orgs/{org}/stack-recommendations` ranks them for stated requirements:

```json
{"workload": "api", "team_languages": ["TypeScript"], "latency": "low", "throughput": "high",
 "realtime": false, "small_footprint": true}
```

The ranking is rule-based and transparent. It scores workload fit, team experience (weighted
highest), latency, throughput, real-time needs and footprint, and lists every point with its
reason. The answer includes a `repository_init` spec for the winner. Add `connection_id` and
`repository`, then post it to `repository-inits`. Tested in `internal/api/stacks_e2e_test.go`.
