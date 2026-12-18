# Fault-injection experiments

Capability: CAP-NEX-029 (resilience lab: isolated, authorized, bounded fault injection with
auto-abort).

An experiment injects **one fault into one target** while a worker probes the service, and checks
that the service survives and recovers. Every experiment is:

- **Isolated.** It cannot target the `production` environment (refused by the API and by a
  database constraint). The provider refuses any target that has not opted in: for Docker, a
  container must carry the label `io.aetherion.chaos=allowed`.
- **Authorized.** It is created as `pending_approval`. Someone other than the requester, with
  the approver, admin or owner role, approves it (`change:approve`), which starts it, or
  rejects it. Requester, approver, comment and outcome are audited.
- **Bounded.** One fault, for at most 600 seconds, with an automatic abort after
  `abort_after_failures` failed probes in a row.

## What a run does

1. **Steady state.** The probe must pass three times in a row. If it does not, the experiment
   ends as `aborted` and nothing is touched.
2. **Inject.** The worker applies the fault:
   - `pause`: freeze the container's processes;
   - `stop`: kill the container;
   - `disconnect`: detach it from `fault.network`.
3. **Observe.** The probe repeats every `interval_ms` until `duration_s` passes, or the abort
   rule fires. The fault can last up to one probe timeout (2 s) longer than `duration_s`.
4. **Revert.** Always: when time is up, on auto-abort, and on any error or cancellation. The
   container is unpaused, started or reconnected, and must be running again.
5. **Recover.** The probe must pass again within `recovery_timeout_s`.

The outcome is `completed`, `aborted` (auto-abort or no steady state) or `failed` (the target was
refused, the revert failed, or the service did not recover). The result holds every probe sample
with its phase (steady, fault, recovery), how long the fault lasted, how many probes failed during
it, and the recovery time. It is saved as `fault_experiment` evidence.

```json
{
  "name": "orders-api-pause",
  "hypothesis": "clients see errors only while the API is frozen and recover at once",
  "environment": "staging",
  "connection_id": "<docker connection>",
  "fault": {"kind": "pause", "target": "orders-api"},
  "duration_s": 30,
  "probe": {"url": "https://orders.staging.example/health", "body_contains": "ok"},
  "interval_ms": 1000,
  "abort_after_failures": 5,
  "recovery_timeout_s": 60
}
```

## How it is tested

`TestFaultExperiments` (internal/api) runs a small HTTP service in a real Docker container and:

- pauses it for 3 s with a tolerant abort rule: probes fail during the pause, the experiment
  completes, and the service recovers;
- kills it for a planned 60 s with an abort after 2 failures: it aborts within a second and the
  container is started again;
- detaches it from its network for 2 s and reattaches it;
- refuses a container without the opt-in label (and leaves it untouched), aborts before
  injecting when the steady-state probe fails, and refuses production, a duration over 600 s,
  an unknown fault, approval by the requester and approval by a viewer.

## Limitations

- Only Docker containers can be targets so far. Kubernetes (for example through Chaos Mesh or
  Litmus), virtual machines and network latency or loss faults are not implemented.
- One fault per experiment; experiments are not scheduled or combined.
- The probe is one HTTP(S) URL checked from the worker.
