# Custom architecture and hybrid environments

Two configuration modes sit beside ready-to-run and guided installs.

## Custom architecture (CAP-ENV-008)

Compose an environment directly instead of picking a published blueprint:

```http
POST /api/v1/orgs/{org}/environments/custom
{
  "name": "custom-one", "type": "development", "ttl_hours": 4,
  "architecture": {
    "inputs":   [{"name": "team", "type": "string", "default": "ca"}],
    "bindings": [{"name": "db", "provider": "postgresql"}],
    "resources": [{"id": "landing", "binding": "db", "operation": "postgres.create_schema",
                   "params": {"database": "app", "schema": "cust_${inputs.team}_${env.short_id}"},
                   "teardown": {"operation": "postgres.drop_schema", "params": {"database": "app", "schema": "cust_${inputs.team}_${env.short_id}", "cascade": true}}}]
  },
  "bindings": {"db": "<connection id>"}
}
```

The composition is validated against the installed providers exactly like a blueprint, then
stored and signed as blueprint `custom-<name>` (tagged `custom`, a new patch version for each
composition) and installed through the normal path. Plans, change policy, approvals,
verification, upgrade and teardown all apply. The caller needs `environment:write`,
`change:create`, `blueprint:write` and `blueprint:publish`.

## Hybrid environments (CAP-ENV-009)

An environment's blueprint resources are its **managed** part. Members record what else it uses:

| mode | what it is | effect |
|------|------------|--------|
| `observed` | an inventory entity | watched only; `stale` when not seen for 24 hours |
| `imported` | an inventory entity | management mode becomes `imported` (needs `inventory:write`) |
| `customer_managed` | an inventory entity plus `owner` | management mode becomes `external`; change policy denies every change to it |
| `external` | an `http(s)` URL or `host:port` | recorded only; no credentials in the endpoint |

```http
POST   /api/v1/orgs/{org}/environments/{id}/members   {"mode": "customer_managed", "entity_id": "...", "owner": "retail-ops"}
GET    /api/v1/orgs/{org}/environments/{id}/members
DELETE /api/v1/orgs/{org}/environments/{id}/members/{mid}
```

Teardown removes only the managed part; members are left alone. Removing a member does not
change the entity's management mode; set it on the entity if its status changed.

Limits: API only; there is no UI page yet.
