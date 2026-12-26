# MinIO (`minio`, CAP-INT-059)

The `minio` provider manages access on a MinIO deployment through its admin API. Buckets and
objects stay with the [`s3` provider](data-store-providers.md), because MinIO speaks S3: use one
connection of each kind for the same server.

```json
{"provider": "minio", "config": {"endpoint": "https://minio.example:9000", "ca_cert": "-----BEGIN CERTIFICATE-----…"},
 "secret_ref": "secret://minio-admin"}
```

The secret is `{"access_key": …, "secret_key": …}` of an account with admin rights. Optional
settings are `region` (default `us-east-1`), `admin_api_version` (`v3` for MinIO community
releases, the default, or `v4` for AIStor), `tls_server_name`, and `allow_http` for a test server.

## Operations

| Operation | What it does | Guards |
|---|---|---|
| `minio.put_policy` | Creates or updates an IAM-style policy | Built-in policies refused; `Version` 2012-10-17 and valid statements required; previous document recorded; a policy that allows `admin:*` is flagged |
| `minio.delete_policy` | Deletes a policy | Refused while any user or group uses it; built-ins refused |
| `minio.attach_policy` / `minio.detach_policy` | Grants or removes a policy for a user or a group | The principal and policy must exist; attaching `consoleAdmin` or an admin policy is flagged |
| `minio.set_user_status` | Enables or disables a user | The connection's own account is refused; previous status recorded |
| `minio.set_bucket_quota` | Sets a hard quota in bytes, or clears it with 0 | Warns when the bucket already holds more than the new quota |

Every operation is idempotent: a plan whose end state already holds is a no-op, and verification
reads the state back.

Discovery reports the deployment (mode, version, servers and drives online), every policy (with
`builtin` and `allows_admin`), every user (status, policies, groups) and every group, with
relationships from users and groups to their policies.

**Never managed:** creating users, access keys or service accounts. The provider never generates
or returns a credential. Group membership, LDAP and OpenID mappings, site replication, tiering,
lifecycle and KMS are left alone.

## How it talks to MinIO

Requests are signed with Signature Version 4 (`pkg/provider/sigv4`, shared with the `s3`
provider). The admin API encrypts some bodies, such as the user list and policy attachments, with
a key derived from the caller's secret key (Argon2id, then AES-256-GCM or ChaCha20-Poly1305 in
the DARE format). The provider implements that scheme itself. Its test decrypts a sample made by
madmin-go v4.11.1, MinIO's own admin client.

## Testing

- `TestSimulatedMinIO` runs every operation against a **simulated** admin API. The simulated
  server recomputes each request's signature and decrypts the encrypted bodies, but it is not
  MinIO.
- `TestLiveMinIO` runs the same cycle against real MinIO `RELEASE.2025-04-22T22-12-26Z`
  (`scripts/test-targets.sh minio`). MinIO no longer publishes that image on Docker Hub, so the
  script builds the release from its Go module source when no image can be pulled. It passes
  in AETHERION's development workspace against that build.
