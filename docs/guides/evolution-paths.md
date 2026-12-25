# Architecture evolution paths

An evolution path (CAP-NEX-038, CAP-XPR-004) moves a system from one state to another in
stages, usually in answer to an evolution finding (an end-of-life engine, a single point of
failure, a duplicated tool). It makes coexistence and rollback explicit instead of a single
big-bang change.

## Shape

`POST /api/v1/orgs/{org}/evolution/paths`:

```json
{
  "name": "Search engine upgrade", "from": "search v1", "to": "search v2",
  "finding_id": "<evolution finding>", "service_id": "<ops service>",
  "stages": [
    {"name": "Prepare", "kind": "prepare", "criteria": [{"type": "manual", "label": "capacity reviewed"}]},
    {"name": "Pilot", "kind": "pilot", "rollback": "scale v2 to 0",
     "criteria": [{"type": "change_succeeded", "change_id": "<change>"}, {"type": "no_open_incidents"}]},
    {"name": "Run both", "kind": "coexist", "rollback": "route reads to v1",
     "criteria": [{"type": "manual", "label": "result parity checked"}]},
    {"name": "Cut over", "kind": "cutover", "rollback": "flip the router back", "criteria": [{"type": "no_open_incidents"}]},
    {"name": "Retire v1", "kind": "decommission", "criteria": [{"type": "no_open_incidents"}]}
  ]
}
```

Rules checked on creation: 2-20 stages; kinds `prepare`, `pilot`, `coexist`, `cutover`,
`decommission`; pilot, coexistence and cutover stages need a rollback plan; a cutover needs a
pilot or coexistence stage before it; decommissioning, if present, is last; every other stage
names at least one criterion.

## Criteria

| Type | Met when |
|---|---|
| `change_succeeded` | the named change has status `succeeded` |
| `no_open_incidents` | the path's service has no triggered, acknowledged or mitigated sev1/sev2 incident |
| `readiness_ready` | the service's latest readiness evaluation is `ready` |
| `manual` | someone other than the path's owner attested it with a note (`POST .../attest` with `criterion` and `note`) |

## Running a path

- `POST .../start` activates stage 1.
- `POST .../advance` validates the current stage against the records. If every criterion is met
  the stage passes and the next one starts (or the path completes); otherwise the results and
  a `stage_validation_failed` event are recorded and the stage stays active.
- `POST .../rollback` with a `reason` leaves a pilot, coexistence or cutover stage
  (`rolled_back`) and re-activates the stage before it, whose criteria must be met again. The
  history records the reason with the stage's rollback plan.
- `POST .../decision` on the decommission stage, by an approver, admin or owner who is not the
  path's owner, with a `rationale`: `decommission: true` (its criteria must be met) completes the
  path as `decommissioned` and resolves the linked finding; `false` completes it as `kept_both`.
- `POST .../abandon` with a reason stops a path.

`GET .../{id}` shows stages with each criterion's last result, the history, the number of
rollbacks and since when both states have coexisted. Every step is audited (`evolution.*`).

Limits: criteria read AETHERION's own records; traffic shifting and the work of each stage are
done through changes, environments or delivery, which the path references but does not run.
