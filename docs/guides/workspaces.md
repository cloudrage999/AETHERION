# Developer workspaces

Browser IDEs on a Docker host, with a persistent home, snapshots, quotas, a TTL, idle stop and
no network egress by default (CAP-DEV-002, 004, 005, 006, 007; CAP-INT-087).

## Set up (organization admin)

1. Add a `docker` connection for the host that will run workspaces (a Unix socket with
   `allow_local_socket`, or `tcp://` with mutual TLS).
2. Set the policy:

```json
PUT /api/v1/orgs/acme/workspaces/settings
{"connection_id": "…", "forwarder_image": "ghcr.io/your-org/aeth-worker:1.0",
 "images": {"openvscode": "gitpod/openvscode-server:1.96.4"},
 "bind_address": "10.0.0.5", "access_host": "dev-host.internal",
 "max_per_user": 2, "max_cpus": 4, "max_memory_mb": 8192,
 "default_ttl_hours": 72, "max_ttl_hours": 720, "idle_stop_minutes": 60, "allow_egress": false}
```

`forwarder_image` is the AETHERION worker image: its `forward` command is the port forwarder
described below. `bind_address` is where the host publishes workspace ports and `access_host`
is the name users reach that address by.

## Use (developers)

| Call | What it does |
|---|---|
| `POST /workspaces` `{"name", "ide", "cpus", "memory_mb", "ttl_hours", "from_snapshot"}` | creates and starts a workspace (`openvscode` by default; `code-server` is implemented but not yet covered by a live test) |
| `GET /workspaces/{id}/access` | the URL and token of your running workspace; only the owner can get it, and every call is audited |
| `POST /workspaces/{id}/stop`, `/start`, `DELETE /workspaces/{id}` | lifecycle; delete removes the home volume, snapshots stay |
| `POST /workspaces/{id}/extend` `{"hours"}` | a new expiry, within the organization's maximum |
| `POST /workspaces/{id}/snapshots` `{"name"}` | copies the home volume of a stopped workspace |
| `DELETE /workspaces/snapshots/{id}` | removes a snapshot |

Quotas are checked before anything runs: workspaces per user, CPUs, memory, TTL, and whether
egress may be requested. Admins can list everyone's workspaces (`?all=true`) and stop or
delete them, but cannot obtain their tokens.

## How a workspace runs

Each workspace is three things on the Docker host, all labelled as AETHERION-managed:

- **The IDE container** with CPU and memory limits, all Linux capabilities dropped,
  `no-new-privileges`, a PID limit, no Docker socket, no host paths, and no platform secrets.
  Its only mount is its home volume, which survives stops and restarts.
- **Its own network.** Without egress the network is Docker-internal: it has no route out,
  so the IDE cannot open connections to the internet, the host's services or other
  workspaces (each workspace has a separate network). With egress allowed (only when the
  organization permits it) the network is a normal bridge, still separate per workspace.
- **A forwarder**, the only container with a published port. It joins the workspace's network
  and the default bridge and passes connections to the IDE. It runs read-only with no
  capabilities and 64 MB of memory.

The access token (the OpenVSCode connection token or the code-server password) is generated
by the control plane and stored sealed with the master key. A worker running a start job
receives it from the credential broker; it is never part of a job's input or result. It is
visible in the IDE container's configuration to whoever controls the Docker host.

## TTL and idle stop

Every minute the control plane stops workspaces whose TTL has passed (an expired workspace
cannot start until it is extended) and checks the forwarder's traffic counters on running
ones. A workspace with no new traffic for `idle_stop_minutes` is stopped. An open IDE tab
keeps sending traffic, so it counts as activity. `POST /workspaces/sweep` runs the check now.

## Snapshots

A snapshot copies the home volume of a stopped workspace (stopping first keeps the copy
consistent) into a snapshot volume on the same host, with a short-lived helper container that
has no network. `from_snapshot` on create seeds the new home from it. Only the owner of the
snapshot's workspace can restore or delete it. Snapshots are not backed up off the host.

## Not covered

Eclipse Theia, toolchain profiles, Dev Containers (`devcontainer.json`) and Kubernetes-hosted
workspaces are not implemented. There is no console page yet; the API is the interface.

Tests: `providers/docker/workspace_test.go#TestLiveWorkspaces` (token access, no default
route, isolation between workspaces, snapshot and restore, persistence) and
`internal/api/workspace_e2e_test.go#TestWorkspaces` (policy, quotas, owner-only access, the
token absent from jobs, idle stop, TTL, snapshot restore). Run `scripts/test-targets.sh workspaces`.
