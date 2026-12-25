# Provider replacement

A provider replacement (CAP-MIG-034) moves everything that will act on one connection in the
future to another: for example from an old PostgreSQL server to its successor. History
(changes, backups already taken, costs, evidence) keeps pointing at the old connection.

```http
POST /api/v1/orgs/{org}/provider-replacements
{"name": "pg-move", "from_connection_id": "...", "to_connection_id": "...", "reason": "server refresh"}
POST /api/v1/orgs/{org}/provider-replacements/{id}/approve    # someone other than the planner
POST /api/v1/orgs/{org}/provider-replacements/{id}/apply
POST /api/v1/orgs/{org}/provider-replacements/{id}/rollback
```

The plan lists every dependent and the operations it will run:

| dependent | what moves | check |
|---|---|---|
| environment resources still standing | the connection their teardown and upgrades run on | each operation (and teardown operation) must be declared by the replacement provider |
| environment bindings | binding values pointing at the old connection | |
| self-service actions | `template.connection_id` (the action version increases) | the template operation must be declared |
| enabled backup policies | the policy's connection | the provider must be the same |

A plan with blockers cannot be approved. Approval and apply both assess again; approval is
refused if the number of dependents changed. Apply rewrites everything in one transaction and
records each old value; rollback restores only references that still point at the
replacement and reports how many it skipped.

Not covered: extension replacement (swapping one installed extension for another), and data
movement itself, which is a database migration (see the migrations guide). Operations are
namespaced by provider, so replacing across different providers is blocked unless the new
provider declares the same operation names.
