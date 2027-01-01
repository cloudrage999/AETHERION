# AI gateway and agent controls

AI is optional. Every core workflow works with no model configured. When an organization
chooses to use models, every call goes through one gateway, and every agent is a bounded,
revocable, audited identity.

In the console this is the **AI gateway** page: ask a model, usage and cost, tool calls waiting
for approval, agents, models and limits.

## Endpoints, models and aliases

1. **Register an endpoint.** Supported providers are `openai`, `anthropic`, `google`, `vllm`,
   `ollama` and `openai_compatible`. Give the base URL and a secret reference for the API key.
   - `deployment_kind` says where the model runs (see [Deployment kinds](#deployment-kinds)).
     It defaults to `external_api` for hosted providers and `customer_hosted` for vLLM and Ollama.
   - `max_classification` is the most sensitive data the endpoint may receive. External APIs
     default to `internal`; every self-hosted kind defaults to `restricted`.
   - `region` is used by residency rules.
   - Private addresses need `AETHER_AI_ALLOW_PRIVATE_URLS=true`. When that is off, the
     connection itself also refuses private addresses, so DNS changes cannot reach them.
2. **Register model versions.** Each version is `name` + `version` with its upstream model id
   and its price per million input and output tokens. Versions are immutable.
3. **Point an alias at versions.** For example, `chat` → `claude@1`, then `gpt@1`. The first
   eligible, healthy target serves the request; the rest are fallbacks. Every change is kept in
   history, `POST …/aliases/chat/rollback` returns to the previous targets, and a version that
   an alias still routes to cannot be deprecated.

```sh
aeth ai chat chat "Summarize yesterday's incidents" --classification internal
aeth ai usage --group model_version
```

## Deployment kinds

| Kind | Meaning | Required fields |
|---|---|---|
| `external_api` | A hosted API run by the model vendor. | an API key reference for OpenAI, Anthropic and Google |
| `customer_hosted` | A model server the organization runs itself. | none |
| `aetherion_managed` | A model server that runs as a workload in this installation's inventory. | `workload_ref`: a registered, non-retired resource |
| `dedicated_gpu` | Reserved GPU capacity. | `gpu_model` and `gpu_count` (1-64) |

Every kind except `external_api` is *self-hosted* (`self_hosted: true` on the endpoint).
Each attempt in a request trace records the endpoint's kind, and
`GET …/ai/usage?group=deployment_kind` totals requests, tokens and cost per kind.

### Hybrid inference

An alias with `"routing": "hybrid"` sends requests to self-hosted targets first, whatever order
they are listed in. External APIs are used only as overflow, when every self-hosted target is
skipped or fails, and only for data up to the alias's `external_max_classification` (default
`internal`). More sensitive data stays on self-hosted endpoints even when an external endpoint's
own ceiling would accept it; the trace records the reason. A hybrid alias needs at least one
self-hosted target. The default `"routing": "ordered"` keeps the listed order.

```sh
curl -X PUT …/ai/aliases/chat -d '{"targets":["<gpu model>","<managed model>","<external model>"],
  "routing":"hybrid","external_max_classification":"internal"}'
```

Limits: AETHERION does not start or scale model servers for these kinds. An `aetherion_managed`
endpoint points at a workload you deploy through the inventory, and `dedicated_gpu` capacity is
declared, not measured. The test suite uses local servers that speak each wire format, with no GPU.

## What the gateway does on every request

| Step | Behaviour |
|---|---|
| Access | `allowed_roles` on the alias. Agents need `agents_allowed`. |
| Rate and budget | Requests per minute per principal, including refused requests. Daily tokens and cost per user, from policy, or per agent. Requests that are still running count with what they may use (input size plus `max_tokens`), so a burst cannot pass together. A caller that hangs up still pays: the request is finished and recorded. |
| Eligibility | An endpoint is skipped, with the reason recorded, when it is disabled, when the request's classification is above its `max_classification`, when its region is outside `allowed_regions`, or when its circuit is open. |
| Injection fencing | Messages marked `untrusted` (logs, tickets, repositories, web pages, tool output) are cleaned of invisible and control characters, scanned, and wrapped in `<untrusted_data>` fences with a random id. A guard instruction is added, and untrusted content can never speak as the system. |
| Redaction | Private keys, cloud and API keys, JWTs, bearer tokens, password assignments, connection strings, emails and card numbers (Luhn-checked) are redacted, plus the organization's own patterns. The mode `block` refuses such requests instead. |
| Routing | Each target is tried in order. Network errors, 429 and 5xx count toward the circuit breaker, which opens for 30 s after 3 consecutive failures. API keys are scrubbed from error text. |
| Trace and cost | Every request is stored with its outcome, refusal reason, each attempt (endpoint, latency, HTTP status), tokens, cost, redaction counts and injection findings. Prompts and outputs are never stored. |

Provider wire formats:

| Provider | Request | Auth |
|---|---|---|
| OpenAI, vLLM, OpenAI-compatible | `POST /v1/chat/completions` | `Authorization: Bearer` |
| Anthropic | `POST /v1/messages` | `x-api-key`, `anthropic-version: 2023-06-01` |
| Google | `POST /v1beta/models/{model}:generateContent` | `x-goog-api-key` |
| Ollama | `POST /api/chat` with `stream: false` | none |

The tests check these formats against local servers that speak them. They have not been run
against the live hosted services.

## Agents

An agent is a service account with an owner and these settings:

- `purpose` and `version`
- `mode` (below)
- `role` (viewer, developer or operator; never above its creator's)
- token `scopes`
- the `tools` it may call
- `max_risk` (read, write or destructive)
- daily token and cost budgets, and tool calls per hour
- an `egress` host allowlist
- `retention_days` for its traces
- an expiry (at most 90 days)

People issue the agent short-lived tokens (`POST /ai/agents/{id}/tokens`, at most 24 hours and
never past the agent's expiry). Agents cannot mint tokens or approve anything.

### Tool calls

The agent asks `POST /ai/tool-calls {tool, arguments, context_request_id?, context_tool_call_id?}`
and gets `allow`, `needs_approval` or `deny` with reasons. It runs the tool itself and reports
the result to `/result`.

A call is **denied** when any of these hold:

- the kill switch is engaged, or the agent is revoked or expired;
- the tool is not granted to the agent;
- the tool's permission is outside the agent's role and scopes;
- the tool's risk is above `max_risk`;
- a URL in the tool or its arguments is outside the egress allowlist;
- the arguments fail the tool's schema;
- the hourly call rate is used up.

If nothing denies the call, the **mode** decides:

| Mode | Read | Write | Destructive |
|---|---|---|---|
| assisted | allow | approval | approval (needs max_risk) |
| supervised | allow | allow | approval |
| autonomous | allow | allow | allow up to max_risk |

**Taint tracking:** a call that cites a model response or a tool result containing likely
prompt injection needs a person's approval, in every mode, unless the call is read-only. Tool
results are scanned when they are reported. The agent names its context itself, so the same rule
applies for 30 minutes after any of its model requests or tool results contained likely
injection, whether the call cites it or not.

### Stopping agents

| Action | Effect |
|---|---|
| Revoke an agent | Its account is disabled, its tokens are revoked and its pending calls are rejected, in one transaction. |
| Kill switch | `PUT /ai/kill-switch {engaged: true, reason}` halts all agents in the organization: their model calls get 423, tool calls are denied and pending calls are rejected. People are not affected. |
| Housekeeping | Runs every minute. Expires agents past their expiry and deletes their traces past retention. |

## Lifecycle agent templates

`GET …/ai/agent-templates` lists ten templates, one for each stage of delivery (CAP-AIF-013).
Create an agent with `{"name": "…", "template": "deployment"}` and it gets the template's
role, scopes, mode and tool-risk ceiling. You may narrow any of them (a lower mode, fewer
scopes, the viewer role, a lower `max_risk`); widening is refused.

| Template | Role | Scopes | At most | People decide |
|---|---|---|---|---|
| `project-creation` | developer | read, work:write, blueprint:write, devportal:write | supervised, write | publishing blueprints, creating environments |
| `architecture` | developer | read, memory:write, devportal:write | supervised, write | accepting decisions |
| `coding` | developer | read, devportal:write, work:write | supervised, write | merging, releasing |
| `review` | viewer | read | assisted, read | every decision |
| `testing` | developer | read, quality:write | supervised, write | waivers and quality-gate exceptions |
| `build` | developer | read, quality:write, supplychain:write | supervised, write | signing policy and exceptions |
| `infra-planning` | viewer | read, policy:simulate | assisted, read | creating and approving changes |
| `deployment` | developer | read, delivery:write, change:create | supervised, write | approving deployments and changes |
| `release` | developer | read, delivery:write, supplychain:write | supervised, write | approving and promoting releases |
| `operations` | developer | read, ops:respond, change:create | supervised, write | approving remediation changes |

No template grants an approval permission or the autonomous mode, so whatever a lifecycle
agent proposes waits for a person. The templates bound what an agent may do; the agent's
reasoning is your model behind this gateway, and AETHERION ships no coding or review logic of
its own. Test: `internal/api/agenttemplates_e2e_test.go#TestLifecycleAgentTemplates` (each
agent's own token, in-scope calls allowed, out-of-scope calls and approvals refused) and
`internal/ai/templates_test.go#TestAgentTemplates`.
