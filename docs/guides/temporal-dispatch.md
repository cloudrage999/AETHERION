# Job dispatch through Temporal

By default every `aeth-worker` polls the control plane for jobs. Large installations can put
a [Temporal](https://temporal.io) cluster in front of the worker fleet instead (CAP-KRN-005).

## How it works

1. A **dispatcher** (any worker started with `AETHER_WORKER_TEMPORAL_DISPATCH=true`) asks the
   control plane which jobs are runnable (`POST /worker/v1/runnable`: ids and attempts only)
   and starts one Temporal workflow per job attempt, with the id `aeth-job-<job id>-<attempt>`.
   The id reuse policy allows a new run only after a failed one, so however many dispatchers
   run, a job attempt is dispatched once.
2. **Temporal workers** run that workflow's single activity: it claims the job by id
   (`POST /worker/v1/claim` with `job_id`) under the worker's own identity and runs it exactly
   like a polling worker, with the same lease, heartbeats, credential broker and result reporting.
3. If the claim finds the job no longer runnable (leased elsewhere, or held back by the
   organisation's concurrency cap), the workflow fails as `not_runnable`, so a later dispatch
   of the same attempt is allowed.

The control plane stays the system of record. Queues, leases, retries and backoff, tenant
concurrency caps, edge placement and dead letters are still decided in PostgreSQL. A Temporal
history holds only the job id, attempt and pools: never inputs, results or credentials.

## Configuration

| variable | default | |
|---|---|---|
| `AETHER_WORKER_TEMPORAL_HOSTPORT` | unset (polling) | Temporal frontend, such as `temporal:7233` |
| `AETHER_WORKER_TEMPORAL_NAMESPACE` | `default` | |
| `AETHER_WORKER_TEMPORAL_TASK_QUEUE` | `aetherion-jobs` | one queue per worker fleet |
| `AETHER_WORKER_TEMPORAL_DISPATCH` | `false` | also run a dispatcher in this worker |

Run at least one dispatcher; more are safe. `AETHER_WORKER_CONCURRENCY` bounds the activities
a worker runs at once.

## Tested and not tested

`TestTemporalDispatch` runs discovery and a full change (plan, apply, verify) through a
Temporal 1.33 development server with two Temporal workers and a dispatcher, checks that each
job ran on a Temporal worker, that each workflow completed, that a second dispatch starts
nothing, and that the workflow input holds job ids only.

Not tested: TLS or mTLS to Temporal (no options for it yet), multi-cluster Temporal, and
Temporal Cloud. Edge agents with placement work through the same endpoints but were not run
through Temporal.
