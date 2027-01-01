# Edge agents for hybrid and restricted networks

Some systems cannot be reached from where the control plane runs: a factory network, a
customer data center, a branch office behind NAT, a regulated enclave. An **edge agent** is an
`aeth-worker` that runs inside that network, connects **out** to the control plane over HTTPS,
and is the only worker allowed to touch the systems there (CAP-KRN-003). Nothing connects in.

## How it works

- A **site** is a name for one such network, such as `plant-7` or `eu-branch-2`.
- A connection is pinned to a site with `"site": "plant-7"` when it is created, or later with
  `PATCH /orgs/{org}/connections/{id}` (`"site": ""` makes it central again; the change
  applies to jobs queued from then on).
- Every job for a pinned connection carries the site. Only an edge agent of the **same
  organization and site** can claim it. Central workers never claim site jobs, so the
  connection's credential is only ever handed to that site's agents. A job whose
  connections (for example, a transfer's two ends, a correlation's log source or a build's host)
  are pinned to different sites is refused, and a connection that moved to a site after its job
  was queued does not give its credential to a central worker.
- Edge agents never claim central work or another organization's work.
- Deployment verification probes can run from a site too: `"site": "plant-7"` on
  `POST /orgs/{org}/deployments/{id}/verifications` checks a release from inside that network.

An edge agent's organization and site come from its **workload identity**, not from anything
the worker says. A worker that authenticates with the shared worker token is always central,
whatever id it presents. So the control plane needs `AETHER_WORKER_AUTH=mtls+token` or `mtls`
and serves TLS directly (see [worker identity](worker-identity.md)).

## Enrolling an agent

An organization administrator issues a single-use token for one agent:

```bash
curl -X POST "$AETHER/api/v1/orgs/acme/edge-agents/enrollments" -H "Authorization: Bearer $TOKEN" \
  -d '{"worker_id": "edge-plant-7-a", "site": "plant-7", "ttl_minutes": 60}'
```

Then, inside the site:

```bash
AETHER_CONTROL_PLANE_URL=https://aetherion.example.com \
AETHER_WORKER_ID=edge-plant-7-a \
AETHER_WORKER_IDENTITY_DIR=/var/lib/aeth-worker \
AETHER_WORKER_ENROLL_TOKEN=aew_... \
AETHER_WORKER_EGRESS_ALLOW=10.20.0.0/16 \
aeth-worker
```

The agent generates its key locally, enrolls, renews its certificate on its own and polls
for work. Its only network needs are outbound HTTPS to the control plane and the site's own
systems. Use the [egress allowlist](worker-egress.md) to keep it to the site's ranges.

A worker id is never taken over: an id that is central or belongs to another organization
or site is refused (409). `GET /orgs/{org}/edge-agents` lists the organization's agents with
their certificate expiry and last contact; `POST /orgs/{org}/edge-agents/{id}/revoke` locks
one out on its next request.

In the console, **Edge agents** shows each agent's state (an agent that has been quiet for five
minutes is marked silent), gives the command that starts a new one, and sets which site handles a
connection. It warns when a site has connections and no agent that is connected.

## Limits

- Run at least two agents per site for availability. A site job waits until an agent of that
  site claims it; nothing else runs it.
- Agents of one site are interchangeable. Use different sites for networks that must not
  share agents.
