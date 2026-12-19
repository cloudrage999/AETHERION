# Change rehearsal

`POST /api/v1/orgs/{org}/environments/{id}/rehearsals` runs an environment upgrade on a
throwaway copy before it runs for real (CAP-NEX-012).

```json
{"version": "1.1.0", "inputs": {"tag": "2.4.0"}, "bindings": {"warehouse": "…"}, "type": "test"}
```

1. The upgrade is previewed on the source. An upgrade that changes nothing is refused.
2. A copy (purpose `rehearsal`, TTL 4 hours or the blueprint's maximum) is installed from the
   source's current blueprint version, inputs, bindings and left-out resources. `bindings`
   overrides connections for the copy; `type` sets its environment type (default: the source's,
   or a non-production type the blueprint allows when the source is production or DR).
3. When the copy is ready it is upgraded exactly as the request says.
4. The copy is torn down with verification.

The rehearsal **passes** only when install, upgrade and teardown all succeed. Each stage's
outcome (`installed`, `upgraded`, `torn_down`), the plan the copy ran and any error are stored
with an evidence bundle (`environment_rehearsal`), audited as `environment.rehearsal_passed` or
`environment.rehearsal_failed`, and published as `environment.rehearsal_finished`. The source is
never touched.

Every change on the copy goes through the change pipeline, so policy and approvals apply to it
as to any non-production environment.

## Which blueprints support rehearsal

A copy must act on its own objects. Before anything runs, and again before the copy's upgrade,
each copy resource is compared with the source's resources on the same connection and operation;
if the parameters are identical the rehearsal is refused (`400`, "does not support rehearsal").
Name objects after `${env.short_id}` in the blueprint, or bind the copy to other connections.

Production and DR copies are not made: a production source is rehearsed in a non-production
environment, which also means production-tier connections must be replaced through `bindings`.

## Tested

`internal/api/rehearsal_e2e_test.go#TestChangeRehearsal` on a real PostgreSQL: a good upgrade
passes and leaves no schemas behind, a broken one (an index on a missing table) fails on the copy
while the source stays on its revision, and a blueprint with fixed schema names is refused.
