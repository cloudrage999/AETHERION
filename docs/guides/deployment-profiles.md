# Deployment profiles: sizing, ports, recovery and limits (CAP-DPL-010)

Every profile AETHERION ships is described here in the same shape: sizing, ports, backup and
restore, upgrade, what it claims about high availability, failure modes and runbooks.
`deploy/profiles_test.go` reads the sizing and port tables below and fails when they
disagree with `deploy/compose/compose.yaml`, `deploy/small/compose.yaml` or
`deploy/helm/aetherion/values.yaml`, and when a profile section misses one of these headings.

Profiles that are **not offered** yet: resilient multi-node (CAP-DPL-003), enterprise private
cloud (CAP-DPL-004), bare metal (CAP-DPL-005), managed cloud cells (CAP-DPL-007) and hybrid
global management (CAP-DPL-008). No document here should be read as a claim for them.

In every profile, an update can be checked, approved and recorded first: [controlled updates](controlled-updates.md).

In every profile, `aetherd` is the control plane and never runs customer work; workers do.
Back up the master key separately from database backups: backups hold secret ciphertexts
only.

## Profile: evaluation

`deploy/compose/compose.yaml` (CAP-DPL-001). One host, for trying AETHERION out.

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| postgres | 1 | none | none | none |
| aetherd | 1 | none | none | none |
| worker | 2 | none | none | none |

Plan for 2 GiB of RAM and 2 cores. Each worker runs 4 jobs at a time.

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 | yes (`AETHER_HTTP_PORT`) | Console and API over plain HTTP |
| 5432 | no | PostgreSQL, Compose network only |

### Backup and restore

None is scheduled. Run `scripts/backup.sh` by hand if the data matters, and restore with
`scripts/restore.sh` as in the small profile. Secrets are environment variables here, which
is why this profile is for evaluation only.

### Upgrade

`docker compose -f deploy/compose/compose.yaml up --build -d`. Migrations run when `aetherd`
starts; the CI smoke test checks state survives a control-plane restart.

### High availability

None. One PostgreSQL, one control plane; the two workers only share job load.

### Failure modes

- Host lost: everything since the last manual backup is lost.
- `aetherd` restarts: workers retry and running jobs resume from durable state.
- One worker lost: the other claims its jobs after they time out.

### Runbooks

- Start: copy `deploy/compose/.env.example` to `.env`, set the secrets, `up --build`.
- Check: `curl localhost:8080/readyz`.
- Smoke test: `scripts/compose-smoke.sh`.

## Profile: small

`deploy/small/compose.yaml` (CAP-DPL-002). One host for a small team. Full guide:
[small self-hosted profile](small-profile.md).

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| postgres | 1 | 1g | 1.0 | 200 |
| aetherd | 1 | 512m | 1.0 | 200 |
| worker | 1 | 1g | 2.0 | 400 |
| backup | 1 | 256m | 0.5 | 100 |

Plan for 3 GiB of RAM and 2 to 4 cores. PostgreSQL runs with `shared_buffers=256MB` and 60
connections; `aetherd` uses 20 of them.

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8443 | yes (`AETHER_HTTPS_PORT`, default 443) | Console and API over HTTPS, served by `aetherd` |
| 5432 | no | PostgreSQL, Compose network only |

### Backup and restore

The `backup` service runs `scripts/backup.sh` every `BACKUP_INTERVAL_SECONDS` (default daily)
and keeps the newest `BACKUP_KEEP` (default 7): a consistent `pg_dump`, the evidence blobs and
a SHA-256 manifest. `scripts/restore.sh` checks the manifest, refuses a non-empty target and
compares the schema version. The smoke test restores the latest scheduled backup into a
scratch PostgreSQL.

### Upgrade

Run a backup (`docker compose restart backup`), load the new images (offline: signed bundles,
see [offline updates](offline-updates.md)), then `up -d --wait`.

### High availability

None. Recovery is restore-from-backup; the recovery point is the last backup.

### Failure modes

- Host or disk lost: restore the latest backup on another host with the same master key.
- Backup fails: the job logs `backup <stamp> failed` and keeps the previous backups.
- Certificate expires: the worker refuses the control plane; replace `tls.crt` and restart.
- Worker lost: jobs time out and are claimed again when it returns.

### Runbooks

- Install, restore and upgrade: [small self-hosted profile](small-profile.md).
- Smoke test: `scripts/small-smoke.sh`.

## Profile: kubernetes

`deploy/helm/aetherion` (CAP-DPL-009): rendering and a server-side dry run are tested; the live
install with AETHERION's Helm provider runs in CI on k3s and in the kind operators job.

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| aetherd | 1 | 1Gi | none | none |
| worker | 2 | 1Gi | none | none |

Requests: `aetherd` 100m CPU and 256Mi, each worker 100m and 128Mi. Production PostgreSQL is
external (`existingSecret` holds its URL); the chart's PostgreSQL pod is for evaluation only.
`aetherd` keeps one replica because its blob store is a ReadWriteOnce volume (10Gi).

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 | no (ClusterIP; Ingress optional) | Console and API; only workers and the ingress namespace may connect (NetworkPolicy) |

### Backup and restore

Back up the external PostgreSQL with its own tooling and the blob volume with a volume
snapshot, at the same time. Restore both, then start `aetherd` with the same master key.

### Upgrade

`helm upgrade` with the new chart and image digests. Migrations run when the new `aetherd`
pod starts.

### High availability

None in this profile: workers scale out, and the control plane is a single replica. For several
control-plane replicas, see the resilient profile.

### Failure modes

- `aetherd` pod rescheduled: the console is unavailable until the volume reattaches.
- NetworkPolicy without the right egress CIDRs: workers cannot reach targets and say so in the
  job error (egress refused).

### Runbooks

- Install and values: [Kubernetes](kubernetes.md).
- Air-gapped images: [offline updates](offline-updates.md).

## Profile: resilient

The resilient multi-node profile (CAP-DPL-003) is the Helm chart with several `aetherd`
replicas. Values:

```yaml
existingSecret: aeth-prod          # database-url points at a highly available PostgreSQL
aetherd:
  replicas: 3
  persistence: {accessMode: ReadWriteMany, storageClass: cephfs}   # any RWX class
worker:
  replicas: 4
```

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| aetherd | 3 | 1Gi | none | none |
| worker | 4 | 1Gi | none | none |
| PostgreSQL | external, highly available (for example CloudNativePG or Patroni with 3 members) | | | |

The chart refuses `aetherd.replicas` above 1 without a ReadWriteMany blob volume, or with the
evaluation PostgreSQL pod.

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 | no (ClusterIP across all replicas; Ingress optional) | Console and API |

### Backup and restore

As for the kubernetes profile: PostgreSQL with its own tooling and the shared blob volume with a
snapshot, taken at the same time.

### Upgrade

`helm upgrade` rolls one replica at a time (`maxUnavailable: 1`, `maxSurge: 0`). Migrations run
under a PostgreSQL advisory lock, so only the first new replica applies them. The others wait,
then start.

### High availability

- Every replica serves the console and API, dispatches events and runs the loops that claim rows
  with `FOR UPDATE SKIP LOCKED`.
- Schedulers that must not run twice (backups, DR drills, compliance scans, remote access
  expiry, AI and workspace housekeeping, cost remediation) run on one elected replica. The
  election is a PostgreSQL session advisory lock on a dedicated connection. If the leader dies,
  PostgreSQL releases the lock and another replica takes over within about 5 seconds. If it
  vanishes without a word (power or network loss), PostgreSQL has to notice first. AETHERION asks it
  to check after 5 seconds of silence, which makes it about 25 seconds; PostgreSQL's own default
  is two hours. Set `tcp_keepalives_idle`, `tcp_keepalives_interval`, `tcp_keepalives_count` or
  `tcp_user_timeout` in the database URL to choose other values. Behind a connection pooler the
  pooler's own settings towards PostgreSQL count, and the lock needs session pooling.
  `/readyz` reports `scheduler_leader` on each replica.
- Replicas spread over nodes (required) and zones (preferred), with a PodDisruptionBudget of
  replicas − 1.

What is tested:
- `TestFailover`: two electors on real PostgreSQL. Exactly one leads; when the server
  terminates the leader's session, the other takes over.
- `TestResilientProfile`: rendering and the refusals.

A multi-node live install has not been run: the kind job installs the chart with one replica,
because kind has no ReadWriteMany storage.

### Failure modes

- A replica or node fails: the Service routes to the others, and leadership moves if it was
  the leader.
- PostgreSQL fails over: every replica reconnects. The leader's connection breaks, so
  leadership is elected again on the new primary.
- The RWX volume becomes unavailable: evidence and backups that need blobs fail loudly; the
  API keeps serving.

### Runbooks

- Install and values: [Kubernetes](kubernetes.md).

## Profile: bare-metal

AETHERION on Linux hosts without Kubernetes (CAP-DPL-005): `aetherd` and `aeth-worker@N` as
hardened systemd services, installed from a release download by
[`deploy/baremetal/install.sh`](../../deploy/baremetal/install.sh).

```sh
# on the control-plane host, from the downloaded release directory
sudo deploy/baremetal/install.sh --dist ./release --role control-plane --require-signature
sudo install -m 0600 /dev/stdin /etc/aetherion/credentials/database-url <<< 'postgres://aetherion:...@db1/aetherion?sslmode=verify-full'
sudo systemctl enable --now aetherd
# on each worker host (copy /etc/aetherion/credentials/worker-token from the control plane)
sudo deploy/baremetal/install.sh --dist ./release --role worker --workers 2
sudo systemctl start aeth-worker@1 aeth-worker@2
```

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| aetherd | 1 per control-plane host | none (systemd default) | none | none |
| aeth-worker@N | as many per host as its cores allow | none | none | none |
| PostgreSQL | your own, on a separate host or cluster | | | |

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 | to workers and users (or behind your reverse proxy) | Console and API |

### Backup and restore

Back up PostgreSQL with its own tooling (AETHERION's pgBackRest provider can manage it), and
`/var/lib/aetherion/blobs` with your file backup, at the same time. Keep
`/etc/aetherion/credentials/master-key` in your secret store: without it, encrypted data can't be
read.

### Upgrade

Run `install.sh` again with the new release. It verifies the checksums (and the signature with
cosign), replaces the binaries, keeps the configuration and credentials, and leaves the
services to restart: `systemctl restart aetherd 'aeth-worker@*'`.

### High availability

One `aetherd` per host. For several control-plane hosts, run `aetherd` on each one with a shared
blob directory (NFS or CephFS) and a highly available PostgreSQL. Singleton schedulers elect a
leader, as in the resilient profile. Workers scale by adding instances and hosts.

### Failure modes

- Credentials missing or unreadable: the service fails at start with the name of the file. No
  secret is ever printed.
- A worker host that cannot reach the control plane: its jobs are re-queued by lease expiry.
- A tampered or incomplete release: `install.sh` refuses it before installing anything.

What is tested: `TestBareMetalProfile` checks the units with `systemd-analyze`, checks their
hardening and that no secret is in the environment, refuses a tampered binary, installs a
release built from this tree into a scratch root, checks that a rerun keeps the credentials,
and starts the installed `aetherd` from the unit's own settings against PostgreSQL until it is
ready. systemd itself is not booted in the test.

### Runbooks

- Worker network allowlists: [worker egress](worker-egress.md).

## Profile: enterprise-private-cloud

The enterprise private cloud profile (CAP-DPL-004) combines the other profiles for an
organization's own Kubernetes and VMs:
- **Control plane:** the resilient profile on the enterprise Kubernetes platform, with
  PostgreSQL from the platform's database service.
- **Workers:** the bare-metal worker install on VMs inside each network segment that holds
  targets, so no inbound path into a segment is needed: workers dial out to the control plane.
  Use workload certificates for workers (`AETHER_WORKER_AUTH=mtls`) instead of the shared token.
- **Images:** from the enterprise registry (`global.imageRegistry`), pinned by digest from a
  signed offline bundle where the platform is restricted.
- **Identity:** your IdP through OIDC, SAML, LDAP or SCIM federation.

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| aetherd | 3 (resilient profile) | 1Gi | none | none |
| aeth-worker | 2 or more per network segment, on VMs | none | none | none |

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 | through the platform's ingress, reachable from worker segments | Console, API and worker job leases |

### Backup and restore

The platform's database backups, plus snapshots of the shared blob volume. Each worker VM is
stateless apart from OpenTofu state, which should use the PostgreSQL state backend.

### Upgrade

Upgrade the chart first, then the workers segment by segment with `install.sh`. Workers of the
previous release keep working during the rollout.

### High availability

As for the resilient profile for the control plane, and per segment through several workers.

### Failure modes

- A segment's workers are down: jobs for connections in that segment wait in the queue, and the
  other segments keep working.
- Worker certificates expire: renew them before they do. The control plane refuses an expired
  certificate, and the worker logs why.

What is tested: the parts, not the whole. `TestResilientProfile`, `TestFailover`,
`TestBareMetalProfile`, worker workload identity in `TestWorkerIdentity`, and image pinning in
`TestLiveImagePush`. No enterprise environment has been installed end to end.

### Runbooks

- [Kubernetes](kubernetes.md), [worker egress](worker-egress.md), [offline updates](offline-updates.md).

## Profile: managed-cell

The managed cloud profile (CAP-DPL-007): the operator runs several isolated cells and a global
management plane. Each cell is a complete installation in the Kubernetes or resilient profile,
with its own PostgreSQL, master key, workers and audit chain; tenants live in one cell. The
global plane is a small installation that keeps the [cell directory](global-directory.md) and
routes sign-ins to the right cell. Cells report outbound to it.

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| global plane aetherd | 2 (resilient profile) | 1Gi | none | none |
| each cell | as its own profile | as its own profile | none | none |

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 on the global plane | yes, through ingress | Directory API, routing, cell reports |
| 8080 on each cell | yes, through the cell's ingress | Console, API and worker job leases for that cell |

### Backup and restore

Each cell is backed up on its own, as for its profile. The global plane holds only the
directory: cells re-create their routes with their next report, so a lost plane database is
restored from backup or rebuilt by registering the cells again (with new report tokens).

### Upgrade

Upgrade the global plane first, then cells one at a time: a cell on the previous release keeps
reporting. Cells can run different releases; each report says which.

### High availability

A cell outage affects only that cell's tenants. A global plane outage stops new routing
lookups but not the cells: users who know their cell's address keep working.

### Failure modes

- A cell stops reporting: it shows as `stale` after five minutes; its routes stay.
- A cell reports but its database fails: it shows as `degraded`.
- A cell's report token leaks: retire the cell and register it again with a new token.

What is tested: `TestGlobalDirectory` (three separate installations in one process) and
`TestCellPlacement` for placement within an installation. Cells on separate clusters are not
tested.

### Runbooks

- [Global management and cells](global-directory.md), [Kubernetes](kubernetes.md).

## Profile: hybrid-global

The hybrid global management profile (CAP-DPL-008): as managed-cell, but some cells are run by
customers in their own infrastructure, registered with `kind: customer`. A customer cell keeps
its data, keys, secrets and workers; the global plane receives only organization slugs, the
version, readiness and a worker count, and never connects into the customer's network.

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| global plane aetherd | 2 (resilient profile) | 1Gi | none | none |
| customer cell | any profile the customer chooses | as its own profile | none | none |

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 8080 on the global plane | yes, through ingress | Directory API, routing, cell reports |
| 443 outbound from a customer cell | no inbound port needed | Reports to the global plane |

### Backup and restore

The customer backs up their own cell. The global plane as for managed-cell.

### Upgrade

The customer upgrades their cell on their own schedule; the directory shows each cell's
release.

### High availability

The customer's cell does not depend on the global plane to run: losing the plane, or the link
to it, only stops routing through the plane.

### Failure modes

- The customer's egress to the plane is blocked: the cell shows as `stale`, and keeps working.
- A customer cell reports an organization another cell serves: the plane refuses that route
  and lists it as a conflict; the existing route stays.

What is tested: `TestGlobalDirectory` with a customer cell, including the takeover refusal and
cross-cell token refusal. No customer environment has been run.

### Runbooks

- [Global management and cells](global-directory.md), [bare metal](deployment-profiles.md) for
  customers without Kubernetes.

## Profile: air-gapped

Not a separate stack: the small or Kubernetes profile installed from a signed offline bundle
(CAP-DPL-006).

### Sizing

| Component | Replicas | Memory limit | CPU limit | Process limit |
| --- | --- | --- | --- | --- |
| registry | 1 | none | none | none |

Add a local OCI registry to the small or Kubernetes sizing above; the bundle's size depends on
the images it carries.

### Ports

| Port | Published | Purpose |
| --- | --- | --- |
| 5000 | inside the air gap | Local OCI registry the bundle is pushed to |

### Backup and restore

As the base profile. Keep the signed bundles: they are the only way to reinstall offline.

### Upgrade

`aeth offline apply --registry` verifies the bundle signature and pushes each image, checking
the pushed digest against the signed one; then upgrade the base profile pinned to those
digests.

### High availability

As the base profile: none.

### Failure modes

- Bad signature or a changed file: `aeth offline apply` stops before anything is pushed.
- Pushed digest differs from the signed one: `apply` fails and names the image; do not use
  that registry content.

### Runbooks

- [Offline updates](offline-updates.md).
