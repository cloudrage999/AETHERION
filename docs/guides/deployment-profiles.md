# Deployment profiles: sizing, ports, recovery and limits (CAP-DPL-010)

Every profile AETHERION ships is described here in the same shape: sizing, ports, backup and
restore, upgrade, what it claims about high availability, failure modes and runbooks.
`deploy/profiles_test.go` reads the sizing and port tables below and fails when they
disagree with `deploy/compose/compose.yaml`, `deploy/small/compose.yaml` or
`deploy/helm/aetherion/values.yaml`, and when a profile section misses one of these headings.

Profiles that are **not offered** yet: resilient multi-node (CAP-DPL-003), enterprise private
cloud (CAP-DPL-004), bare metal (CAP-DPL-005), managed cloud cells (CAP-DPL-007) and hybrid
global management (CAP-DPL-008). No document here should be read as a claim for them.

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

`deploy/helm/aetherion` (CAP-DPL-009, still planned: rendering and a server-side dry run are
tested, a live install has not been observed passing).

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

None claimed. Workers scale out; the control plane is a single replica.

### Failure modes

- `aetherd` pod rescheduled: the console is unavailable until the volume reattaches.
- NetworkPolicy without the right egress CIDRs: workers cannot reach targets and say so in the
  job error (egress refused).

### Runbooks

- Install and values: [Kubernetes](kubernetes.md).
- Air-gapped images: [offline updates](offline-updates.md).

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
