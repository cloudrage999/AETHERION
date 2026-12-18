# API contract testing (CAP-CQS-014)

AETHERION checks HTTP API contracts in two ways: it compares a new OpenAPI or Swagger document
with the last one a repository published, and it calls a running provider to see that it answers
as its contract says. Both are in `pkg/contract`, so the CLI works without a server.

Tested by `internal/api/contract_e2e_test.go#TestContracts` (AETHERION's own 640-operation
OpenAPI 3.1 contract, the gate, and the running server verified against it) and
`pkg/contract/contract_test.go#TestLiveContractGitea` (the real Swagger 2.0 contract of Gitea 1.22
diffed and verified against a running Gitea).

## Contracts

OpenAPI 3.x and Swagger 2.0, in JSON or YAML. `$ref` is resolved inside the document (external
files are not fetched), with a guard for cycles; `allOf` is merged; `nullable` and `x-nullable`
are read. Operations are matched by method and path shape, so `/users/{id}` and `/users/{name}`
are the same operation.

## Breaking changes

A change is breaking when a client written against the old contract would stop working:

| Request side | Response side |
|---|---|
| operation removed | success response removed or changed to another status |
| required parameter added, or a parameter became required | response type changed |
| parameter type changed | response property removed (unless the object allows extra properties) |
| request body became required | property became optional, or may now be null |
| required request property added | |
| request enum value removed, request type changed | |

`integer` to `number` on a request is a widening and not breaking. Added operations, optional
parameters, new response properties and new enum values are reported as non-breaking changes.

## In CI

```sh
aeth quality contract api/openapi.yaml --name public-api      # repo and commit from $GITHUB_* or $CI_*
aeth quality contracts https://github.com/acme/shop --name public-api
aeth quality contract-show CONTRACT_ID                       # full list of changes
```

`aeth quality contract` exits 3 when the upload breaks consumers. Each upload is compared with the
latest contract of the same name from another commit, is stored with its report, and writes an
evidence bundle (the document and the diff). The quality gate takes
`"require_compatible_contracts": true`: the commit fails when its latest contract of any name is
breaking, and also when no contract was uploaded for it.

The API is `POST /orgs/{org}/quality/contracts?repo=…&commit=…&name=…` (body: the document),
`GET /orgs/{org}/quality/contracts?repo=…` and `GET /orgs/{org}/quality/contracts/{id}`,
with the `quality:write` and `quality:read` permissions.

## Locally

```sh
aeth contract diff old.yaml new.yaml           # exit 3 when new breaks consumers of old
aeth contract verify openapi.yaml --base https://api.example.com/v1 \
  --path org=acme --only "GET /orgs/{}/quality/gate,GET /me" --auth-env API_AUTH
```

`verify` sends **GET requests only**; operations with path parameters are skipped unless
`--path` gives a value. Each JSON response is checked against the schema documented for its
status: types, required properties, enums, nested objects and the first 20 array items. A status
the contract does not document is a violation. `--auth-env` names an environment variable that
holds the `Authorization` header, so the token never appears on the command line.

## Limits

- Verification does not send POST, PUT, PATCH or DELETE, and does not generate request bodies.
- `oneOf`/`anyOf` and string formats are not validated; `discriminator` is ignored.
- An optional property sent as `null` is accepted: Swagger 2.0 cannot mark a `$ref` nullable, and
  many servers (Gitea among them) send `null` instead of leaving the key out.
- There is no consumer-driven (Pact-style) contract broker; the producer's contract is the reference.
