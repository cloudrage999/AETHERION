# Secret migration by re-issuance

CAP-MIG-030 moves connection credentials to another secret store **without ever exporting
the old value**. Each credential is re-issued instead of copied.

1. `POST /secret-migrations` takes `{"name", "connection_ids", "target": "vault"|"local", "target_path"}`.
   - A connection whose provider can re-issue its credential is marked `pending`. Today that
     is PostgreSQL (the login role's password).
   - Any other connection is marked `manual`. Create a new credential at the source, store it
     in the target, and point the connection at it. Never copy the old value.
2. `POST /secret-migrations/{id}/run` (organization admin) handles each pending connection:
   - The control plane generates a new 256-bit random credential and writes it **only** to
     the target: a new Vault KV v2 entry with check-and-set 0 (never overwriting), or a new
     local secret.
   - A worker in the changes pool authenticates with the current credential and runs
     `ALTER ROLE <current_user> PASSWORD <new>`. The statement is quoted by PostgreSQL itself.
   - The worker then proves a fresh login with the new credential and checks that the old
     one is now refused.
   - The worker receives the new credential from the credential broker (role `reissue`). The
     broker resolves it only for that job and only from the migration record. It never comes
     from the job input.
3. Once the issuer holds the new credential, the connection points at the new reference.
   The item records the principal, `applied`, `new_verified` and `old_rejected`.
4. If the job fails before the issuer changed, the connection keeps its current credential.

Passwords never appear in job inputs, job results, audit payloads or API responses; the
test checks this. Delete the old secret at the source yourself once you are satisfied:
AETHERION does not read it out to move it.

Tested in `internal/api/secretmig_e2e_test.go` against PostgreSQL and a Vault dev server.
