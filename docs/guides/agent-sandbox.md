# Sandboxed agent runs

An organization's AI agents (see [AI gateway and agents](ai-gateway.md)) can run
code in a sandbox whose only way out is an **egress gate** that also acts as a **secret broker**
(CAP-AIF-009). AI stays optional: nothing here runs unless an administrator configures the
sandbox and someone starts a run.

## How a run is isolated

```
            internal network (no route out)            uplink network
 ┌────────────────────┐        ┌──────────────────────┐        ┌──────────────┐
 │ agent container    │ proxy  │ egress gate          │  dial  │ allowlisted  │
 │ uid 65534, ro root ├───────►│ (aeth-worker image)  ├───────►│ hosts only   │
 │ no caps, limits    │        │ allowlist + broker   │        └──────────────┘
 └────────────────────┘        └──────────────────────┘
```

* The agent container sits on a Docker network created with `Internal: true`, so it has no
  route anywhere except to the gate. It runs as user 65534 with all capabilities dropped,
  `no-new-privileges`, a read-only root file system, a 64 MB `noexec` tmpfs at `/tmp`, CPU,
  memory (no swap) and process limits, and is killed at the run's timeout.
* The gate (`aeth-worker egress-gate`) is the only container attached to both the internal
  network and the uplink network. It accepts proxy requests (`HTTP_PROXY`/`HTTPS_PROXY` are set
  for the agent) and allows only hosts on the run's allowlist, matched by name (`host` or
  `*.domain`). IP literals are always refused, names resolving to loopback are refused, and
  the worker's network guard refuses link-local and cloud metadata addresses.
* The run's allowlist is the agent's own egress rules, or a narrower subset given at start.
  A run cannot widen it.
* Secrets are granted to a run by name, each mapped to a secret **reference**. The control
  plane resolves them only when the worker starts the run, through the worker credential
  broker for that job, and passes them to the gate. The agent fetches one with
  `GET $AETH_BROKER_URL/v1/secrets/{name}` and `Authorization: Bearer $AETH_BROKER_TOKEN`; a
  name not granted to the run returns 404 and a wrong token 401.
* Every gate decision (egress allowed or refused, secret served or refused) is logged as one
  JSON line with the host or the secret name, never a value, and returned in the run result.
* The broker re-checks the agent (active, not expired) and the organization's AI kill switch
  when the worker asks for credentials, so a run queued before a revocation never starts.
* All the run's containers and its network are removed when it ends.

## Configure

```http
PUT /api/v1/orgs/{org}/ai/agent-sandbox
{"connection_id": "<docker connection>", "gate_image": "ghcr.io/…/aeth-worker:<version>",
 "uplink_network": "bridge", "image_prefixes": ["registry.example.com/agents/"],
 "max_cpus": 1, "max_memory_mb": 512, "max_timeout_s": 900}
```

`uplink_network` cannot be `host` or `none`. Runs may only use images under `image_prefixes`.

## Run

```http
POST /api/v1/orgs/{org}/ai/agents/{id}/runs
{"image": "registry.example.com/agents/researcher:1", "command": ["run"],
 "egress": ["docs.example.com"], "secrets": {"docs": "vault:kv/agents#docs"}, "timeout_s": 300}
```

The answer is `202` with the run (`status: queued`; secret **names** only). `GET
/ai/agent-runs/{id}` returns the exit code, a log tail, the gate's decisions and the sandbox
settings that applied. Starting a run needs `ai:agents`; the settings need `ai:manage`.

## Multi-agent workflows

`POST /ai/agent-workflows` runs up to 8 steps in order; each step is one sandboxed run of one
agent (CAP-AIF-012):

```json
{"name": "brief", "steps": [
  {"name": "research", "agent_id": "<researcher>", "run": {"image": "registry.example.com/agents/researcher:1"}},
  {"name": "write", "agent_id": "<writer>", "run": {"image": "registry.example.com/agents/writer:1"}, "approval": true, "use_input": true}]}
```

* The plan is fixed when the workflow starts and every step is validated then: agents cannot
  add steps, start other agents or change the order.
* Each step runs with its own agent's authority: its egress rules, the sandbox image list and
  ceilings. A writer with no access to a host cannot reach it because a researcher could.
* With `use_input`, the tail of the previous step's log (at most 16 KiB) is passed as
  `AETH_INPUT`. It is untrusted data: the platform never interprets it as instructions.
* With `approval`, the workflow waits (`awaiting_approval`) until someone with `ai:approve`
  other than its starter decides with `POST /ai/agent-workflows/{id}/decide`. A rejection
  cancels the workflow.
* A step that fails, times out or errors stops the workflow. Every step is re-validated when it
  starts, so a revoked agent or an engaged kill switch stops the workflow at its next step.
* `POST /ai/agent-workflows/{id}/cancel` stops further steps; a run already started finishes
  within its timeout.

## Limits (stated honestly)

* Docker is the only sandbox host. The gate's environment carries the granted secret values,
  so anyone with access to the Docker API of the sandbox host can read them while the run is
  alive; treat that host like the worker itself.
* HTTPS is tunnelled (CONNECT) and allowed or refused by host name; the gate does not inspect
  TLS traffic. Raw TCP, UDP and DNS from the agent have no route.
* Agent tool calls made through the AI gateway keep their own policy (tools, risk, approvals);
  the sandbox limits what code inside the run can reach.

Tested by `pkg/egress` unit tests, `providers/docker` `TestLiveAgentRun` (allowed and refused
hosts, no direct route by name or address, broker token and grants, read-only root, user,
timeout kill, cleanup), `internal/api` `TestAgentSandboxRuns` (control plane, worker,
audit, kill switch) and `TestAgentWorkflows` (handoff, per-agent egress, approval gate,
failure, rejection, kill switch) against a live Docker Engine.
