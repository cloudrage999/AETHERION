# Developer workspaces

Browser IDEs and SSH workspaces for desktop IDEs on a Docker host, with a persistent home, snapshots, quotas, a TTL, idle stop and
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

The **Workspaces** page does all of this; the calls below are the same actions in the API.
"Connect" shows the address and the token, and only to the workspace's owner.

| Call | What it does |
|---|---|
| `POST /workspaces` `{"name", "ide", "cpus", "memory_mb", "ttl_hours", "from_snapshot"}` | creates and starts a workspace (`openvscode` by default, or `code-server`) |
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

## Dev Containers

A workspace can run inside the project's own dev container image. The admin lists the image
prefixes that may be used (empty, the default, disables the feature):

```json
PUT /api/v1/orgs/acme/workspaces/settings
{…, "devcontainer_images": ["mcr.microsoft.com/devcontainers/", "registry.internal/dev/"]}
```

A developer then passes the project's `devcontainer.json`, as an object or as its text with
comments and trailing commas:

```json
POST /api/v1/orgs/acme/workspaces
{"name": "app", "devcontainer": "{ // from .devcontainer/devcontainer.json\n \"image\": \"mcr.microsoft.com/devcontainers/go:1\", … }"}
```

| Key | What happens |
|---|---|
| `image` | Required, and must start with an allowed prefix (otherwise 403). |
| `remoteUser` / `containerUser` | The container runs as that user; the workspace folder is handed to it. |
| `workspaceFolder` | Where the workspace's volume is mounted and the IDE opens (default `/workspaces/project`). Variables such as `${localWorkspaceFolderBasename}` are refused. |
| `containerEnv`, `remoteEnv` | Set in the container. |
| `postCreateCommand` | String or array form; runs once, in the workspace folder. Output goes to `.aetherion/post-create.log`, with a `post-create.done` or `post-create.failed` marker next to it. The IDE starts either way. |
| `build`, `dockerFile`, `dockerComposeFile`, `features`, `initializeCommand` | Refused (400): nothing is built on the workspace host. Bake features into the image. |
| `privileged`, `capAdd`, `securityOpt`, `runArgs`, `mounts`, `workspaceMount` | Refused (400): the workspace keeps the platform's isolation. |
| Anything else (`customizations`, `forwardPorts`, other lifecycle commands, …) | Ignored, and listed in the response's `devcontainer_ignored`. |

The IDE is OpenVSCode Server, mounted read-only from its own image into the project
container (a Docker image mount, so the host needs Docker Engine 28 or newer). The image needs
glibc (Debian, Ubuntu and the `mcr.microsoft.com/devcontainers` images do; Alpine does not)
and `/bin/sh`. code-server cannot be used with a dev container. The no-egress network,
forwarder, token access, quotas, idle stop and snapshots work as for any other workspace.

## Eclipse Theia

`"ide": "theia"` runs an Eclipse Theia browser image (CAP-INT-088). The admin names it in
`images.theia`; it must serve `/home/project` on port 3000 (Theia's own images do; the tests use
`theiacloud/theia-cloud-demo`). Theia has no login of its own, so the forwarder runs in
token mode: the access link carries `?tkn=…`, the forwarder checks it, sets it as an
HttpOnly, SameSite=Strict cookie and redirects to the same page without it, and refuses any
request without that cookie. The token never reaches Theia. WebSockets pass through the gate.
Home volume, quotas, TTL, idle stop, snapshots and the no-egress network are as for other
workspaces; dev containers are not supported with Theia.

## Desktop IDEs over SSH

A workspace with `"ide": "ssh"` runs sshd instead of a browser IDE, so desktop IDEs and
terminals connect to it: VS Code (Remote-SSH), JetBrains Gateway (IntelliJ IDEA, CLion and the
other JetBrains IDEs), Visual Studio's remote Linux targets, Qt Creator's remote devices and a
plain `ssh` (CAP-DEV-009).

1. The admin builds the image from `deploy/images/workspace-ssh` (Ubuntu 24.04 with OpenSSH,
   git, a C/C++ toolchain, gdb and cmake) and sets `"images": {"ssh": "<your registry>/workspace-ssh:<tag>"}`.
   There is no public default image.
2. The developer creates the workspace with their public keys:
   `{"name": "remote", "ide": "ssh", "ssh_keys": ["ssh-ed25519 AAAA… me@laptop"]}`
   (1-10 OpenSSH keys; DSA is refused).
3. `GET …/workspaces/{id}/access` (owner only) returns `ssh`: `host`, `port`, `user`
   (`workspace`), a `known_hosts` line, an `ssh_config` entry (`Host aeth-<name>`), and
   `links.vscode` (`vscode://vscode-remote/ssh-remote+aeth-<name>/home/workspace`) and
   `links.jetbrains_gateway`.

How it is secured:

- sshd runs as the unprivileged `workspace` user (uid 1000) with no capabilities, keys only
  (no passwords, no keyboard-interactive), local port forwarding only, and no X11, agent
  sockets or tunnels.
- The host key is derived from the workspace's sealed access token, so the platform can give
  the exact `known_hosts` line and the first connection needs no trust-on-first-use. The worker
  passes the key and the authorized keys in the container environment; the entrypoint writes
  them to a private directory outside the home volume and removes them before sshd starts. They
  are still visible to anyone who can inspect containers on the Docker host, like the
  code-server password.
- The forwarder, the no-egress network, quotas, TTL and snapshots are the same as for browser
  workspaces. Idle stop counts SSH traffic like any other.
- The public keys are stored with the workspace; audit records hold only their count.

Without egress the workspace cannot download IDE backends. Set VS Code's
`remote.SSH.localServerDownload` to `always`, and let JetBrains Gateway upload the backend
from the client. Only the SSH connection is tested here (key login with a pinned host key,
refused wrong keys and passwords, persistence across a restart); the IDE clients themselves
are not run in the test suite.

## Not covered

Building dev container images or
features, Compose-based dev containers, port forwarding for `forwardPorts` and
Kubernetes-hosted workspaces are not implemented.

Tests: `providers/docker/workspace_test.go#TestLiveCodeServer` (password login), `#TestLiveWorkspaces` (token access, no default
route, isolation between workspaces, snapshot and restore, persistence) and
`internal/api/workspace_e2e_test.go#TestWorkspaces` (policy, quotas, owner-only access, the
token absent from jobs, idle stop, TTL, snapshot restore), `providers/docker/workspace_test.go#TestLiveDevContainer`
(ubuntu:24.04 as its `ubuntu` user: post-create output, folder owner, token-only access) and
`internal/api/devcontainer_e2e_test.go#TestDevContainerWorkspaces` (allowlist, refused and ignored
keys, JSONC, the IDE served from the project image), `providers/docker/workspace_ssh_test.go#TestLiveSSHWorkspace`
and `internal/api/workspace_ssh_e2e_test.go#TestSSHWorkspaceIDEAccess` (SSH workspaces), `providers/docker/workspace_theia_test.go#TestLiveTheiaWorkspace`
and `pkg/forward/token_test.go#TestServeToken` (Theia behind the token gate). Run `scripts/test-targets.sh workspaces`.
