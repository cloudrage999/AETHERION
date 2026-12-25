# Kubernetes-hosted integrations

Some tools run *inside* Kubernetes and are driven through their custom resources: Velero,
Crossplane, Tekton, Chaos Mesh and Litmus. AETHERION's providers for them talk to the cluster's
API server with a service account token (`server`, `ca_cert`, optional `tls_server_name` and a
`namespaces` allowlist, the same settings as the [Kubernetes provider](kubernetes.md)). They never
install or upgrade the tools themselves: when a tool's CRDs are not served, the provider says so
and does nothing.

**How these were tested, honestly.** AETHERION's own development workspace has a real Kubernetes
API server (k3s) but cannot start pods. Each provider's tests therefore run against the tool's
real CRDs on that real API server (so every object AETHERION writes is validated by the real
schema), with the tool's controller *simulated* by the test: it writes only the status fields
the real controller documents. The `Kubernetes operators` workflow
(`.github/workflows/operators.yml`, script `scripts/kind-operators.sh`) installs the real tools on
a kind cluster on GitHub's runners (Velero with SeaweedFS as S3 storage) and runs the same tests
with the real controllers (`AETHER_TEST_*_LIVE=1`). Until that job has passed, treat these integrations as built against
the documented APIs, not proven against the running tools.

## Velero (`velero`, CAP-INT-100)

- **Configuration:** the shared settings plus `velero_namespace` (default `velero`) and
  `wait_seconds` (how long verification waits for Velero, default 600).
- **Health:** the API server answers, `velero.io/v1` is served, and at least one backup storage
  location is `Available`.
- **Discovery:** storage locations (provider, bucket, default, last validation), schedules (cron,
  namespaces, last backup), backups (namespaces, location, TTL, items backed up, errors, warnings,
  completion and expiry) and restores, with stored-in, produced-by-schedule and restores-from
  relationships.
- **`velero.create_backup`:** namespaces (`["*"]` for all), excluded resources, a label selector,
  TTL, storage location and whether to snapshot volumes (off by default). The plan dry-runs the
  object on the API server. Verified only when Velero reports `Completed` with no errors;
  `PartiallyFailed` or `Failed` is `verification_failed`.
- **`velero.create_schedule` / `delete_schedule`:** a cron schedule with the same backup
  template, verified `Enabled`. Deleting a schedule keeps its backups.
- **`velero.delete_backup`:** creates Velero's own DeleteBackupRequest, so Velero removes the
  stored data too; verified when the backup object is gone. High risk.
- **`velero.restore`:** only from a `Completed` backup; optional namespace subset and namespace
  mapping (both checked against the connection's allowlist); existing objects are left alone
  unless `existing_resource_policy` is `update`, which the plan warns about. Verified when the
  restore is `Completed` without errors.

Objects AETHERION creates carry `app.kubernetes.io/managed-by: aetherion`; an existing object of
the same name without that label is a conflict, never adopted.

Tested by `providers/velero/velero_test.go#TestLiveVelero` (CRDs from Velero 1.17's own installer
via `scripts/test-targets.sh velero-crds`; simulated controller here, real Velero with S3-compatible
storage in the CI kind job, which also checks that a restored ConfigMap appears in the mapped
namespace).

## Crossplane (`crossplane`, CAP-INT-018)

- **Configuration:** the shared settings plus `wait_seconds` (default 900).
- **Health:** `pkg.crossplane.io/v1` is served and every installed package reports `Healthy`.
- **Discovery:** providers, functions and configurations (package reference, current revision,
  Installed and Healthy), compositions (composite type, mode), composite resource definitions
  (group, kind, referenceable version, scope, Established) and every composite resource of an
  established XRD with its Ready and Synced conditions and the resources it composed.
- **`crossplane.install_package`:** a provider, function or configuration from an OCI package
  that must be pinned by a version tag or digest (`:latest` and untagged references are refused).
  An existing package created by AETHERION with another reference is updated in place. Verified
  when Crossplane reports Installed and Healthy with the requested reference.
- **`crossplane.remove_package`:** refused for a provider while managed resources of its kinds
  exist (found through the provider revision's CRDs).
- **`crossplane.create_resource`:** a composite resource of an established XRD at its
  referenceable version; namespaced XRDs (Crossplane v2) need a namespace within the connection's
  allowlist, cluster-scoped ones refuse one. `spec.crossplane` is Crossplane's and refused.
  The plan warns that what is provisioned depends on the composition. Verified Synced and Ready.
- **`crossplane.delete_resource`:** the plan counts the composed resources and warns that
  Crossplane deletes them unless their deletion policy is Orphan; verified when the composite is gone.

Tested by `providers/crossplane/crossplane_test.go#TestLiveCrossplane` (Crossplane 2.0's CRDs from
its image via `scripts/test-targets.sh crossplane-crds`, a namespaced XRD; package, XRD and
composite controllers simulated here). The CI kind job runs real Crossplane for the package
install, health and removal; composite resources against real cloud providers are not exercised
anywhere, because that needs cloud credentials.

## Tekton Pipelines (`tekton`, CAP-INT-028)

- **Configuration:** the shared settings plus `wait_seconds` (default 3600) and `recent_runs`
  (pipeline runs per namespace kept in discovery, default 50).
- **Discovery:** tasks and pipelines (parameters, tasks, task references) and the newest pipeline
  runs per namespace with their Succeeded status, reason, timing and task run count.
- **`tekton.run_pipeline`:** starts a PipelineRun of an existing Pipeline. The plan checks the
  parameters against the pipeline (unknown ones refused, required ones without defaults must be
  given), that required workspaces are bound (emptyDir, `pvc:<claim>`, `configmap:<name>` or
  `secret:<name>`; host paths are not offered), and dry-runs the run on the API server. Optional
  service account and timeout. Verified only when Tekton reports `Succeeded`; a failed run is
  `verification_failed` and names the failed pipeline tasks.
- **`tekton.cancel_run`:** sets `spec.status: Cancelled`; verified when Tekton reports the run
  cancelled. A finished run is a noop.
- **`tekton.delete_run`:** deletes a finished run (its task runs and pods go with it); running
  runs are refused.

Tested by `providers/tekton/tekton_test.go#TestLiveTekton` (Tekton 1.0's CRDs from its release
via `scripts/test-targets.sh tekton-crds`, a real Task and Pipeline whose busybox step succeeds,
fails or sleeps by parameter; controller simulated here, real Tekton running the step in a pod
in the CI kind job).

## Chaos Mesh (`chaosmesh`) and LitmusChaos (`litmus`), CAP-INT-096

Both act only on Deployments whose owners opted in with the label `io.aetherion.chaos=allowed`,
and only in namespaces the connection allows.

**Chaos Mesh** is a fault injector for AETHERION's own [fault experiments](fault-injection.md)
(approval, steady-state probe, auto-abort and evidence stay in AETHERION). Use the Chaos Mesh
connection as the experiment's target with `fault.target` = `namespace.deployment`:

| Fault kind | Chaos Mesh object |
|---|---|
| `stop` | PodChaos `pod-kill`, one pod |
| `pause` | PodChaos `pod-failure`, all pods, for at most the experiment's duration |
| `disconnect` | NetworkChaos `partition`, both directions, from the pods of namespace `fault.network` |

Injection counts only when Chaos Mesh reports `AllInjected`. The revert deletes the experiment and
waits until Chaos Mesh has removed it (recovery done) and the Deployment is fully available again.
Discovery lists every Chaos Mesh experiment, schedule and workflow with Selected, AllInjected,
AllRecovered and Paused, and marks the ones AETHERION started. `chaosmesh.stop_experiment` deletes
any experiment (someone else's runaway one, too) and is verified when it is gone.

**Litmus:** `litmus.run_experiment` starts a ChaosEngine running one installed ChaosExperiment
(from ChaosHub, such as `pod-delete`) against an opted-in Deployment with a given service account
and duration. The plan checks the experiment, the service account and the opt-in, and dry-runs
the engine. Verified only when the ChaosResult verdict is `Pass`; `Fail`, `Stopped` or `Error` is
`verification_failed`. `litmus.stop_engine` sets `engineState: stop` and is verified when the
engine reports stopped. Discovery lists experiments, engines (target, state) and results (phase,
verdict).

Tested by `providers/chaosmesh/chaosmesh_test.go#TestLiveChaosMesh` (all three fault kinds,
opt-in and allowlist refusals, revert, stop) and `providers/litmus/litmus_test.go#TestLiveLitmus`
(Litmus's real pod-delete definition from chaos-charts 3.12; pass, fail and stop), against the
real CRDs (`scripts/test-targets.sh chaos-crds`) with the controllers simulated here and real in
the CI kind job.

## Kubernetes workload migration (`/k8s-migrations`, CAP-MIG-024)

Moves the definitions of application namespaces from one `kubernetes` connection to another with
the same lifecycle as repository and virtual machine migrations: copy passes in a worker,
verification, and a cutover that needs a second person and writes evidence.

```
POST /api/v1/orgs/{org}/k8s-migrations
{"name": "move shop", "source_connection_id": "…", "target_connection_id": "…",
 "repositories": ["shop"], "target_prefix": "dr-"}
POST …/k8s-migrations/{id}/sync     # copy pass
POST …/k8s-migrations/{id}/verify   # compare every object
POST …/k8s-migrations/{id}/cutover  # then a second person: …/cutover/decision
```

- `repositories` names the namespaces (1-50). `kube-*` and `default` are refused. `target_prefix`
  (optional) renames them on the target, so one cluster can be both ends.
- Copied in dependency order: service accounts, config maps, secrets, claims, roles, role
  bindings, services, deployments, stateful sets, daemon sets, cron jobs, ingresses, network
  policies, autoscalers and disruption budgets. Objects owned by a controller (ReplicaSets, Pods,
  Jobs) are skipped because their owners recreate them, as are the default service account,
  `kube-root-ca.crt`, service account token secrets and Helm release records.
- Cluster-assigned fields are dropped (uid, resource version, status, cluster IPs, node ports,
  bound volume names) and role binding subjects follow the namespace rename. Objects are applied
  with server-side apply (field manager `aetherion-migration`).
- Each object is compared by a hash of its portable form; a later pass applies only changed
  objects and reports the rest as `unchanged`. Verification reports `verified`, `mismatch` or
  `missing_on_target`, and cutover is refused until a verification is clean.
- **Not copied:** volume contents (claims are recreated empty; use Velero or a restic migration
  for data), custom resources, cluster-scoped objects (CRDs, cluster roles, storage classes) and
  Helm release history. Secret values pass through the worker and are never stored or logged.

Tested with `internal/api/k8smig_e2e_test.go` on a real k3s API server, moving a namespace into a
prefixed namespace on the same cluster. Two separate clusters and running workloads on the
target were not tested here (pods cannot start in this test environment).
