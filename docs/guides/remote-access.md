# Remote access: just-in-time sessions without shared credentials

The remote operations center gives people time-boxed access to servers and desktops:

- Access is requested with a reason and expires on its own.
- Production access is always approved by a second person.
- No browser, CLI or agent ever receives a target's password or private key.

## Targets

A target is an SSH, RDP or VNC endpoint. It has a tier (`development`, `staging`,
`production`), a maximum session length (5 to 480 minutes), and a credential mode:

| Mode | How people connect | What the platform holds |
|---|---|---|
| `ssh_ca` | Directly with `ssh`, using a short-lived certificate for their own key | the organization's SSH CA key, sealed with the master key |
| `secret` | Through an Apache Guacamole gateway, in the browser | a secret reference (`local:`, `env:` or `vault:`) to the password or SSH private key |
| `none` | Through the gateway; the target asks for credentials itself | nothing |

```sh
curl -X POST $AETHERION/api/v1/orgs/acme/remote/targets -d '{
  "name": "build-01", "protocol": "ssh", "host": "10.0.4.11", "username": "deploy",
  "tier": "development", "require_approval": false, "max_minutes": 60 }'
```

Production targets always require approval, whatever `require_approval` says.

## Access for a change

A request can name a change (`change_id`, or `aeth remote request web-01 --reason … --change ID`). The
access then ends with that change: no session can be opened once the change has finished, failed or
was cancelled, and within a minute the grant is revoked and its sessions are ended. Access for a change
that is already over is refused. The time limit and the approval stay as they are.

## SSH with certificates

Each organization has its own Ed25519 SSH CA. Hosts trust it once:

```sh
aeth remote ca        # prints the CA key and the sshd_config lines
```

```
TrustedUserCAKeys /etc/ssh/aetherion_ca.pub
RevokedKeys /etc/ssh/aetherion_revoked_keys
```

Then `aeth ssh build-01 --reason "debug runner disk"` does the following:

1. It requests access, or reuses an active grant.
2. It creates a throwaway Ed25519 key on your machine.
3. It gets a certificate for that key. The certificate is valid only for the target's login
   name and only until the grant ends.
4. It runs `ssh` with the certificate and deletes the key when `ssh` exits.

The private key never leaves your machine, and the platform never stores a password.

To revoke a session, the platform lists its key in the RevokedKeys file at
`GET /remote/ssh-ca/revoked-keys`. Hosts should refresh that file every minute with a
read-only token. Certificates also expire on their own.

Direct SSH sessions cannot be recorded by the platform, so a target with `record: true`
must use a gateway.

## RDP, VNC and SSH through Guacamole

Register a gateway running the `guacamole-auth-json` extension. The extension's
`json-secret-key` (32 hex digits) is stored as a secret and referenced:

```sh
curl -X POST .../remote/gateways -d '{"name":"guac","url":"https://guac.internal/guacamole",
  "key_ref":"vault:secret/guacamole#json-secret-key","recording_path":"/var/lib/guacamole/recordings"}'
```

When a session starts, AETHERION builds the connection, including the resolved credential.
It signs the connection with HMAC-SHA256 and encrypts it with AES-128-CBC under the shared
key. It then exchanges the result for a Guacamole session token (`POST /api/tokens`). The
browser gets a URL that carries only that token.

With `record: true`, the connection asks Guacamole to record the session (and to keep a
typescript for SSH) under `recording_path/<session-id>`. A target set to record cannot use a
gateway that has no recording path.

Revoking or expiring a gateway session invalidates its token (`DELETE /api/tokens/<token>`),
which drops the connection.

## Access requests

```sh
aeth remote request db-win --reason "rotate the SQL Server certificate" --minutes 45
aeth remote requests --pending          # approvers
aeth remote approve <id> "change CHG-1042"
aeth remote open db-win                 # prints the gateway URL
aeth remote revoke <session-id> "maintenance window closed"
```

How requests work:

- A reason is required.
- You can have one open request or grant per target.
- The requester can never approve their own request.
- An approved grant lasts the requested number of minutes, counted from approval.
- A session ends at whichever comes first: the end of the grant or the target's maximum
  session length.
- Requests that nobody decides expire after 24 hours.
- Revoking a grant ends all of its sessions.

Every request, decision, session start and session end is in the audit log. Each ended
session is also sealed as `remote_session` evidence. The evidence records who connected,
why, who approved it, when the session started and ended, how it ended, the key fingerprint
or the recording reference, and the outcome of the gateway logout.

## Permissions

| Permission | Roles |
|---|---|
| `remote:read` | everyone |
| `remote:request` | developer, operator, admin |
| `remote:approve` (approve, deny, revoke) | approver, admin |
| `remote:manage` (targets, gateways) | operator, admin |

## OpenBao

Secret references can point at OpenBao or Vault KV version 2:
`vault:<mount>/<path>#<field>`, for example `vault:secret/shop/db#password`. Set
`AETHER_OPENBAO_ADDR`, `AETHER_OPENBAO_TOKEN` and, if you use namespaces,
`AETHER_OPENBAO_NAMESPACE` on the control plane. Deleted or destroyed versions are refused.

## Limits

- The Guacamole exchange was tested against the documented API with a stand-in server. It
  has not yet been checked against a live Guacamole deployment.
- MeshCentral is not supported yet.
- The platform does not proxy terminals itself.
