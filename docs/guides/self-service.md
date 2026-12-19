# Developer self-service actions

Self-service actions (CAP-DEV-013) let a platform team publish curated, typed forms that
developers run without knowing connections, operations or blueprint bindings. Each action
fixes everything except its declared inputs and produces one of:

- a **change** through the normal change pipeline (policy, risk-based approval, execution in
  a worker, independent verification, evidence), or
- an **environment** from a published blueprint, with the bindings the action fixes.

## Publishing an action

Organization admins publish with `PUT /api/v1/orgs/{org}/self-service/actions/{name}`.
Publishing again creates a new version; each run records the version it used.

```json
{
  "title": "Create a database schema",
  "kind": "change",
  "allowed_roles": ["developer", "operator"],
  "requires_approval": false,
  "max_runs_per_day": 5,
  "fields": [
    {"name": "schema", "type": "string", "required": true, "pattern": "[a-z][a-z0-9_]{2,30}"}
  ],
  "template": {
    "connection_id": "<postgresql connection>",
    "operation": "postgres.create_schema",
    "environment": "development",
    "title": "Schema ${inputs.schema} for ${requester}",
    "params": {"database": "app", "schema": "${inputs.schema}"}
  }
}
```

Fields have a `type` of `string`, `integer`, `boolean` or `enum`, with `required`, `default`,
`pattern` (anchored), `max_length` (default 200), `min`/`max` and `enum` values. There is no
secret type: inputs are stored with the run, so secrets stay in connections.

Templates use `${inputs.<field>}` and `${requester}`. A string that is exactly one placeholder
takes the input's typed value (so `"ttl_hours": "${inputs.hours}"` becomes a number);
placeholders inside longer strings are interpolated as text. Publishing refuses placeholders
that name no field, and refuses templates that let inputs choose the connection, the
operation, the blueprint or a binding.

An environment action:

```json
{
  "title": "Load-test environment", "kind": "environment",
  "fields": [{"name": "name", "type": "string", "required": true, "pattern": "[a-z][a-z0-9-]{2,20}"},
             {"name": "hours", "type": "integer", "default": 4, "min": 1, "max": 24}],
  "template": {"name": "${inputs.name}", "type": "test", "blueprint_id": "<blueprint>",
               "bindings": {"platform": "<connection>"}, "ttl_hours": "${inputs.hours}"}
}
```

## Running

`GET /self-service/actions` shows each member the enabled actions their role may run.
`POST /self-service/actions/{name}/runs` with `{"inputs": {...}, "note": "..."}` checks the
inputs against the form (unknown inputs are refused), the role and the daily limit (429 when
reached), then either creates the change or environment on the requester's behalf (status
`submitted`, with `result_kind` and `result_id`) or holds the run (`awaiting_approval`).

If the change or environment module refuses the rendered request (for example an environment
name already in use or a type the blueprint does not allow), the run is recorded as `failed`
with that error and nothing is created.

`GET /self-service/runs/{id}` returns the run with `result_status`, the live status of the
change or environment it created. Developers see their own runs; approvers and admins see all.

## Approval

For actions with `requires_approval`, approvers, admins and owners decide with
`POST /self-service/runs/{id}/decision` (`{"approve": true, "note": "..."}`). The requester
cannot decide their own run. Approval creates the change or environment for the requester;
rejection creates nothing. The resulting change still goes through change policy, so a
production change may need its own approval as well.

Every publish, request, decision, submission and failure is audited
(`selfservice.action_published`, `selfservice.run_requested`, `selfservice.run_approved`,
`selfservice.run_rejected`, `selfservice.run_submitted`, `selfservice.run_failed`).

## CLI

```
aeth actions                                   # what you may run, required inputs marked *
aeth run new-schema schema=team_alpha --note "for the beta"
aeth run sandbox name=lt-dev hours=2           # values are typed by the action's form
aeth requests [--status awaiting_approval]
aeth requests approve RUN_ID --note "go" · aeth requests reject RUN_ID
```

Limits: an action creates one change or one environment; multi-step workflows are composed
with blueprints. There is no console form yet: actions run through the API, the SDKs and the
CLI.
