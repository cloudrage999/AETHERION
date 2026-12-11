# Infrastructure providers: Kubernetes, SSH hosts and OpenTofu

Three first-party providers change real infrastructure. All three run only in the worker,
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

Limitations: state is local to the worker that owns the workspace; only the builtin
`terraform` provider is exercised in tests.
