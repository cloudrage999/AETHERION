# Infrastructure providers: Kubernetes, SSH hosts, OpenTofu, Packer, Docker, Redfish and IPMI BMCs

First-party providers that change real infrastructure. They all run only in the worker,
take credentials from a secret reference resolved for one job, plan before they act and
verify independently afterwards. Their tests run against real targets: a k3s cluster, an
OpenSSH server and the `tofu` binary (`scripts/test-targets.sh up`, CI job *live-targets*).

## Kubernetes (`kubernetes`)

Connection: `server` (https only), `ca_cert` (PEM), optional `namespaces` allowlist and
`allow_cluster_scoped`. Secret: a service account token. TLS verification cannot be turned off.

Discovery lists the cluster version, nodes (capacity, readiness, roles), namespaces,
Deployments, StatefulSets, DaemonSets, CronJobs, Services, Ingresses, NetworkPolicies,
PVCs/PVs/StorageClasses, ConfigMaps (key count only), ResourceQuotas (with usage) and
autoscalers, with relationships (service routes to workload, ingress to service, workload uses
claim/config map, claim bound to volume, autoscaler scales workload). Argo CD Applications and
Flux Kustomizations/HelmReleases are discovered with sync, health and revision when their CRDs
exist. **Secrets are never read.**

| Operation | Plan | Verification |
| --- | --- | --- |
| `kubernetes.apply` | server-side apply **dry run** with admission; create/update/noop with changed paths; previous objects recorded for rollback | a fresh dry run must produce no difference; workloads must roll out |
| `kubernetes.scale` | current and desired replicas | `spec.replicas` and rollout |
| `kubernetes.delete` | the object, recorded for re-creation | the API returns 404 |

When the configuration is in place but a rollout does not become ready within
`wait_seconds`, the change ends **`partially_applied`**, not succeeded and not failed. Secrets
in manifests are refused, field conflicts are reported and never forced, and privileged pod
settings (`hostNetwork`, `hostPath`, privileged containers) or unpinned images raise the risk
to high.

## Linux hosts over SSH (`ssh`)

Connection: `host`, `port`, `user`, **`host_key` (required; any other key is refused)**,
`allowed_paths`, `allowed_commands`. Secret: an OpenSSH private key.

Discovery reads hostname, OS, kernel, CPUs, memory, uptime, machine kind (bare metal, VM or
container from DMI data), filesystems, network interfaces and listening TCP ports.

- `ssh.write_file` writes atomically under an allowed path, keeps the previous version as
  `<path>.aetherion.bak`, and is verified by SHA-256 and mode read back from the host.
- `ssh.restore_backup` puts the backup back (the rollback of a write).
- `ssh.run_command` runs only commands listed exactly in `allowed_commands`; with an allowlisted
  `verify_command` its exit status decides verification, otherwise the outcome is
  **inconclusive** because AETHERION cannot know what a command did.

## OpenTofu (`opentofu`)

Connection: `workspace`, `allowed_providers`, optional `plugin_dir` (no downloads). Secret:
optional JSON object of environment variables for providers.

`opentofu.apply` writes the inline module into the workspace, runs `tofu init`, checks the lock
file against `allowed_providers` **before any provider plugin runs**, and saves the plan; apply
uses exactly that saved plan (tofu refuses it if state changed). Verification runs a fresh
`plan -detailed-exitcode` and requires no changes. `opentofu.destroy` verifies that the state is
empty.

Sandboxing: tofu runs with a minimal environment (no worker credentials or proxies), `local-exec`,
`remote-exec`, `file` provisioners and the `external` data source are refused, and secret values
are redacted from output. Changes whose `origin` is `untrusted_pull_request` can be planned but
are never applied (CAP-INF-018).

### Third-party providers from a mirror (CAP-INT-015)

Terraform-compatible providers run from a filesystem mirror on the worker, so plans never
reach a registry. Build the mirror from HashiCorp's release server:

```sh
scripts/tofu-provider-mirror.sh /var/lib/aetherion/tofu-mirror random 3.7.2
```

The script checks the zip against the release's `SHA256SUMS`. With
`AETHER_HASHICORP_KEY=<HashiCorp public key file>` and gpg installed it also verifies the
signature of `SHA256SUMS`; otherwise it prints that the signature was not checked. Point the
connection at the mirror and allow the provider:

```json
{"workspace": "pets", "plugin_dir": "/var/lib/aetherion/tofu-mirror",
 "allowed_providers": ["registry.opentofu.org/hashicorp/random"]}
```

A provider that is in the mirror but not in `allowed_providers` is refused before it runs.
The lock file records the mirrored build.

### Shared state for several workers

By default a workspace's state lives on the worker that ran it. With more than one worker, the
plan, apply and verify jobs of one change can land on different workers. Set
`state_backend: pg` on the connection and put `PG_CONN_STR` (a PostgreSQL connection string)
in its secret. State then lives in PostgreSQL in the schema `aetherion_<workspace>` and is
locked with advisory locks, so any worker can plan, apply, verify and discover. Modules may not
declare their own `backend`: the connection decides where state lives. `TestSharedStateAcrossWorkers`
plans on one worker, applies on a second and verifies on the first against real PostgreSQL.

Limitations: with the default local backend, state is local to the worker that owns the workspace. Of the third-party
providers only `hashicorp/random` is exercised in tests; providers that need cloud
credentials get them only from the connection secret and are untested.

## Packer (`packer`, CAP-INT-017)

Builds images from inline Packer templates. Install Packer and the Docker plugin from
HashiCorp's release server, checked against the release checksums:

```sh
scripts/packer-plugin-mirror.sh /opt/aetherion/bin /var/lib/aetherion/packer-plugins
```

Connection: `plugin_dir` (required; plugins are never downloaded at build time),
`allowed_plugins` (for example `github.com/hashicorp/docker`), optional `docker_host`. Secret:
optional JSON object of environment variables for builders, redacted from all output.

`packer.build` takes `name`, `files` (`*.pkr.hcl`), `variables` and `image` (the
`repository:tag` the template's `docker-tag` post-processor produces). The plan writes the
template, runs `packer init` and `packer validate`, and is a no-op when the same template and
variables already built the image and the tag still points at it. Apply runs `packer build`
and records the image ID the build reported. Verification asks the Docker Engine whether the
tag points at that ID.

Templates are limited to what runs inside the build: the `docker` source, `shell`
provisioners (they run in the build container) and the `docker-tag` post-processor. Data
sources, `shell-local`, `file` provisioners and functions that read the worker's files
(`file()`, `templatefile()`, `fileset()` and similar) are refused, as is any plugin outside
`allowed_plugins`. Packer runs with a minimal environment and update checks off.

Limitations: only the Docker builder is allowed and tested. Cloud and VM builders, pushing to
registries, and HCP Packer are not supported.

## Docker Engine (`docker`)

Connects over `unix:///var/run/docker.sock` (only with `allow_local_socket`, because the socket
grants root on the worker's host) or `tcp://host:2376` with mutual TLS; plain TCP is never used.

Discovery: the engine (version, OS, CPUs, memory, storage driver, security options), containers
with state, image, published ports and Compose project, images with tags and digests, networks
and volumes, plus `hosts`, `runs`, `attached_to` and `mounts` relationships. Environment values,
logs and container filesystems are never read.

| Operation | Plan | Verification |
| --- | --- | --- |
| `docker.run_container` | create, start an existing stopped container, or noop; image pull if missing; ports bound to `127.0.0.1` unless another address is given (every-interface bindings warn) | running, memory and CPU limits applied, not privileged |
| `docker.stop_container` / `start_container` / `restart_container` | current state | resulting state |
| `docker.remove_container` | only containers labelled `io.aetherion.managed`; running ones need `force`; named volumes are kept | the container is gone |

Containers are always created with memory and CPU limits, `no-new-privileges`, a PID limit,
`NET_RAW` dropped and rotated logs. Privileged mode, host network or PID namespaces, host bind
mounts and added capabilities are refused at validation.

### Networks, segmentation and volumes (CAP-INF-009, CAP-INF-014)

| Operation | Plan | Verification |
| --- | --- | --- |
| `docker.create_network` | bridge network with an optional subnet and gateway; `internal` networks get no route out of the host; a subnet overlapping any existing network is refused; changing an existing network is refused | exists, internal flag, subnet |
| `docker.remove_network` | only networks AETHERION created, with no containers attached | gone |
| `docker.connect_container` | lists the containers it will be able to reach; warns when the network is not internal | attached |
| `docker.disconnect_container` | refuses to detach a container's last network | detached |
| `docker.create_volume` | local driver | exists |
| `docker.remove_volume` | only volumes AETHERION created and no container uses; states the size and warns that the data is deleted | gone |

Only containers AETHERION created are attached or detached. Discovery adds each network's
subnets and whether AETHERION manages it, and each volume's size and the containers using it.
Overlay, macvlan and IPv6 networks and volume drivers other than `local` are not managed.

`TestLiveNetworks` checks segmentation with real traffic: two internal networks cannot reach
each other, a container attached to both can, and detaching it cuts the path again.
Object storage buckets are managed by the [S3 provider](data-store-providers.md) and
Kubernetes volumes and storage classes are discovered by the Kubernetes provider.

## Redfish BMCs (`redfish`, CAP-INT-013)

Connects to a server's baseboard management controller over the DMTF Redfish API.

- **Configuration:** `url` (https), `user`, and the password as the secret. Use a dedicated
  operator account, not the BMC administrator. BMCs often have private certificates: give
  them in `ca_cert`. There is no insecure mode.
- **Discovery:** the service, each system (manufacturer, model, serial, BIOS version, CPUs,
  memory, power state, health, boot override), each chassis and each manager (BMC firmware).
  Relationships record which manager manages and which chassis houses each system.
- **`redfish.set_boot_override`:** sets the one-time or continuous boot target (Pxe, Hdd, Cd,
  BiosSetup and so on). The target is checked against the values the system allows, and the
  change is read back after it is made.
- **`redfish.power`:** sends `ComputerSystem.Reset` (On, ForceOff, GracefulShutdown,
  GracefulRestart and so on). It is high-risk and destructive, so change policies apply. It
  is verified only when `PowerState` reaches the expected state within the wait. A BMC that
  accepts the request but does not change state gives `verification_failed`.

Limitations:

- Firmware updates, BIOS settings, virtual media and BMC accounts are not managed (IPMI has its own provider, below).
- Tested only against the DMTF Redfish Mockup Server (`scripts/test-targets.sh infra`). The
  mockup stores boot overrides, but it only acknowledges power actions without changing
  state, so its power test is expected to end in `verification_failed`.

## IPMI BMCs (`ipmi`, CAP-INT-012)

For servers whose BMC has no Redfish, or where Redfish is disabled. IPMI 2.0 over LAN (RMCP+,
"lanplus") is spoken in pure Go; nothing shells out to `ipmitool`.

- **Configuration:** `host`, `port` (623), `user` (an operator account; IPMI names are at most
  16 characters) and the password as the secret. `cipher_suite` pins 3, 8, 12 or 17; 0 lets
  the client negotiate. IPMI 1.5 sessions are not offered, because their authentication is weak.
  The worker egress policy is checked against the resolved address before any packet is sent.
- **Discovery:** the BMC (manufacturer and product ids, firmware, IPMI version, SEL fill level)
  and its chassis (power state, power, cooling and drive faults, intrusion, power restore policy).
- **`ipmi.power`:** Chassis Control with `on`, `off`, `soft_off` (ACPI shutdown request),
  `cycle` or `reset`. High-risk and destructive, so change policies and approvals apply. The
  plan states the current power state and is a noop when nothing would change; cycle and reset
  are refused while the machine is off. Verified only when the chassis power state reaches the
  expected state within the wait.
- **`ipmi.set_boot_device`:** `none`, `pxe`, `disk`, `cdrom` or `bios`, for the next boot or
  persistently, legacy or EFI. The device selector is read back.

Tested by `providers/ipmi/ipmi_test.go#TestLiveIPMI` against OpenIPMI's BMC simulator
(`scripts/test-targets.sh ipmi`), which drives a simulated host that really changes power state
and boot device. The test also holds the host's power fixed while the BMC acknowledges a power
down, and checks the result is `verification_failed`, not success.

Limitations: no serial-over-LAN, sensors, FRU or SEL entries, firmware or BMC configuration; the
persistent and EFI boot flags are set but not read back; not yet run against a physical server.

## BMC management (CAP-INF-002)

Both BMC providers follow the same rules: power actions are high-risk changes with an exact plan,
policy and approvals; success means the BMC reports the expected power state afterwards, not that
it accepted the command; credentials are secret references for an operator account; and the
worker's egress policy applies. Use Redfish where the BMC offers it and IPMI otherwise.

## MeshCentral (`meshcentral`, CAP-INT-043)

For fleets managed by a self-hosted MeshCentral server: machines running the Mesh agent, Intel
AMT devices and agentless devices reached by address. AETHERION signs in to MeshCentral's control
WebSocket (`/control.ashx`) as a dedicated account and keeps to inventory and organization.

- **Configuration:** `url` (https only), `user`, the password as the secret, `ca_cert` with
  MeshCentral's `root-cert-public.crt` when it uses its own certificates, and `tls_server_name`
  when the certificate name differs from the URL host. Skipping certificate checks is refused.
  Accounts with two-factor sign-in cannot use the control channel; create one for AETHERION with
  rights on the groups it should see.
- **Discovery:** the server, device groups (kind: agent, intel_amt, local or ip_kvm; description;
  whether the account administers the group; device count) and devices (host, OS, and for agent
  and AMT devices whether the agent, AMT or a relay is connected and the power state). `groups`
  limits discovery to named groups and warns about names it cannot see.
- **`meshcentral.create_device_group`:** an agent group or a local (agentless) group, with a
  description. A noop when the group exists with that kind; a conflict when it exists with another.
- **`meshcentral.delete_device_group`:** only a group with no devices, and only when the account
  administers it. Devices and agents are never removed with a group.
- **`meshcentral.add_local_device` / `remove_local_device`:** register or remove an agentless
  device (name, host, OS windows, linux or macos) in a local group. Agent-managed devices are
  refused, because removing one would uninstall its agent's registration.

Names are matched exactly; when two groups (or two devices in one group) share a name the change is
refused rather than guessing.

Tested by `providers/meshcentral/meshcentral_test.go#TestLiveMeshCentral` against MeshCentral
1.3.3 from npm (`scripts/test-targets.sh meshcentral`) with its own root CA: wrong password and
untrusted certificate refused, both group kinds created, a local device added, discovered and
removed, and the refusals above.

Limitations: remote desktop, terminal, file transfer, power and wake-on-LAN actions, commands and
agent installation are deliberately not offered; they stay in MeshCentral with its own rights and
audit trail. No real Mesh agent or AMT device was connected in the test, so their connection and
power fields are read as MeshCentral documents them but not observed live.
