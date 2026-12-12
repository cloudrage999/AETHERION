# Organization quotas

Platform operators limit what each organization may consume (CAP-FIN-005). Members see
their quotas and usage at `GET /api/v1/orgs/{org}/quotas`; only platform administrators can
change them, at `PUT /api/v1/platform/orgs/{org}/quotas`. No row means no limit.

| Kind | Counts | Enforced when |
|---|---|---|
| `connections` | connections | a connection is created |
| `secrets` | stored (`local:`) secrets | a new secret name is stored (replacing a value is not new usage) |
| `workspaces` | workspaces not deleted or failed | a workspace is created |
| `backup_storage_bytes` | encrypted bytes of backups that have not expired | a backup artifact is stored: one that does not fit fails the backup |
| `concurrent_jobs` | the organization's jobs running at once | a worker claims work; `0` holds the organization's jobs in the queue |

```sh
curl -X PUT https://aetherion.example/api/v1/platform/orgs/acme/quotas -H "Authorization: Bearer $AES" \
  -d '{"limits":{"connections":50,"backup_storage_bytes":107374182400,"concurrent_jobs":4,"workspaces":null}}'
```

A refused operation answers `409 quota_exceeded` with the limit and current usage. Checks
for one organization and kind are serialized inside the transaction, so two concurrent
requests cannot both slip under a limit. Every change is audited as `quota.set`.

Environment quotas (live environments, per owner, resources, TTL) are a separate,
organization-managed control: see the environments guide. Budgets that block over-budget
provisioning are part of FinOps budgets.

Tested by `internal/api/orgquota_e2e_test.go#TestOrgQuotas`.
