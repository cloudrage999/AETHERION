# Developer portal

The developer portal gathers what a developer needs around their own work: the services they
own and what is happening to them, the API catalog with contracts, where an issue has got to,
repositories, the dependencies the system ships and how it fits together. The console page is
**Developer portal**; everything is also in the `aeth` CLI and the API.

## My work (CAP-DEV-019)

`aeth me` shows the services you own with open incidents, your open changes, changes waiting
for someone else's approval, failing pipelines and recent deployments of your services, and
your environments. Ownership comes from the service's owner.

## API catalog and contracts (CAP-DEV-015, DAT-011)

```sh
aeth api add orders-api --title "Orders" --service SERVICE_ID
aeth api import orders-api openapi.yaml                  # JSON or YAML, OpenAPI 3.0 or 3.1
aeth api import orders-api openapi.yaml --fail-on-breaking   # in CI: exit 3 on breaking changes
aeth api show orders-api [--version 1.2.0]
aeth api versions orders-api
```

Each import is a new version (bump `info.version`); importing an identical document is
refused. The import is compared with the previous version. Breaking changes are removed
operations, removed success responses, new required parameters, parameters that became
required or changed type, and request bodies that became required. Added operations,
optional parameters and deprecations are reported but do not break.

**Contract checks.** Record the requests and responses your integration tests make, then:

```sh
aeth api contract orders-api interactions.json --commit $GITHUB_SHA   # exit 3 if any fail
```

`interactions.json` is a list of `{name, method, path, status, content_type, response_body}`.
Each interaction must match an operation (literal paths win over templated ones), its status
must be declared (or covered by `2XX` or `default`), and a JSON body must match the response
schema: types, `required`, `properties`, `additionalProperties: false`, `items`, `enum`,
`nullable`, `oneOf`, `anyOf` and `allOf`, with local `$ref`s. AETHERION never calls your API;
it only checks what your tests recorded. Formats (`date-time`, `email`) and numeric or string
limits are not checked yet.

## Trace an issue (CAP-DEV-014)

```sh
aeth commits push --range origin/main..HEAD     # from CI, after checkout
aeth trace PAY-123
```

Commit messages are scanned for tracker keys (`PAY-123`) and `#123` references; `CVE-` and
`GHSA-` identifiers are ignored. A trace follows the issue to pipeline runs of those commits
(or of branches named after the issue), releases built from those runs (or whose notes name
the issue), and their deployments, and says how far it got.

## Repositories (CAP-DEV-001)

`aeth repos` lists repositories seen in pipelines, quality scans, coverage reports and
commits, with the services built from them, the last run, commit count, open high or
critical findings at the latest scanned commit, and the latest coverage.

## Dependencies (CAP-DEV-016)

`aeth deps log4j` and `aeth deps --drift` read the newest SBOM of every artifact in the latest
release of each service. You see which services ship which version of a package, packages
shipped in more than one version, and copyleft licenses (GPL family, MPL, EUPL, SSPL).
Services whose releases carry no artifacts with SBOMs do not appear.

## Architecture (CAP-DEV-018)

`aeth arch` and the Architecture tab lay services out by call depth: services nobody calls
on the left, what they depend on to the right, then the inventory entities they run on.
APIs appear next to the service that exposes them.

## Export (CAP-XPR-007)

`aeth export org.json` (organization admins) writes the organization's configuration and
records as JSON in the `aetherion-export/v1` format: one entry per table with its rows, a row
count, whether it was truncated (50 000 rows per table) and a SHA-256 of the rows. Secret
values, sessions, API token hashes, SSH CA and signing keys, SCIM tokens and user credentials
are never exported; secret references are. Importing an export is not available yet.

## Maturity and connector scorecards (CAP-XPR-005)

`aeth maturity` scores each capability domain: planned 0, prototype 1, beta 2, GA 3, as a
share of all-GA, with the share of built capabilities that name test evidence.
`aeth scorecards` grades each provider's declaration: contract version, tested versions,
discovery, rollback and risk declared for every operation, limits documented, catalog
mapping, backup support declared and configuration described.

## Role-aware navigation (CAP-CMD-002)

The console shows a page in the navigation only when your role and token scopes include the
permission that page needs. The API enforces the same permissions regardless.

## Permissions

`devportal:read` is in every role. `devportal:write` (register APIs, import contracts, run
contract checks, push commits) is held by developers, operators and admins. Dependencies need
`supplychain:read`; export needs `org:admin`.
