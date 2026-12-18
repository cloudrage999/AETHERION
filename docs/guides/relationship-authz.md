# Relationship-based authorization (OpenFGA)

Roles (`owner`, `admin`, `operator`, `developer`, `approver`, `viewer`, `auditor`) remain
AETHERION's primary access model. When roles are too coarse, an organization can switch on
relationship-based authorization backed by its own [OpenFGA](https://openfga.dev). For example,
it can let one viewer operate one environment, or limit developers to the projects they work on.
This is off by default.

## Configure (org admin)

```http
PUT /api/v1/orgs/{org}/relationship-authz
{"url": "https://fga.internal:8080", "token_ref": "vault:fga#key", "mode": "grant"}
```

* `token_ref` is a secret reference. The key is resolved per call and is never stored or returned.
* AETHERION creates one store per organization and writes its own model:

  | type | relations |
  |---|---|
  | `team` | `member` (users) |
  | `project` | `owner`, `editor` (or owner), `viewer` (or editor) |
  | `environment` | `operator` (or editor of its project), `viewer` (or operator, or viewer of its project) |

  An environment's project comes from AETHERION's own records and is passed as a contextual
  tuple, so moving an environment needs no tuple maintenance.

## Modes

| mode | effect on environment operations (extend, teardown) |
|---|---|
| `grant` | The role decides as before. A member whose role lacks the permission may still act on an environment where they are `operator`. |
| `restrict` | Below admin, the role **and** the `operator` relationship are both required. Owners and admins are never restricted. |

API tokens keep their scopes. A relationship never widens a token beyond them.

## Grants (`members:manage`)

```http
POST /orgs/{org}/relationship-grants  {"subject": "user:<user id>", "relation": "operator", "object": "environment:<id>"}
POST /orgs/{org}/relationship-grants  {"subject": "user:<user id>", "relation": "member",   "object": "team:sre"}
POST /orgs/{org}/relationship-grants  {"subject": "team:sre#member", "relation": "editor", "object": "project:<id>"}
DELETE /orgs/{org}/relationship-grants/{id}
GET /orgs/{org}/relationship-check?user_id=…&relation=operator&object=environment:<id>
```

Grants are validated against the model and the organization. A user must be a member, and
projects and environments must exist. Each grant is written to OpenFGA first, then recorded and
audited (`relauthz.granted`, `relauthz.revoked`).

## Failure behaviour

If OpenFGA cannot answer, a relationship never grants anything. In `restrict` mode, restricted
operations are refused with 503 until it answers again. Admins are unaffected, so an outage
cannot lock the organization out.

## Tested

`internal/api/relauthz_e2e_test.go` runs against a real OpenFGA server. It covers configuration
and validation, direct, team and project grants, revocation, both modes, and fail-closed behaviour
when OpenFGA is unreachable.
