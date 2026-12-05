# AI gateway and agent controls

AI is optional. Every core workflow works with no model configured. When an organization
chooses to use models, every call goes through one gateway, and every agent is a bounded,
revocable, audited identity.

## Endpoints, models and aliases

1. **Register an endpoint.** Supported providers are `openai`, `anthropic`, `google`, `vllm`,
   `ollama` and `openai_compatible`. Give the base URL and a secret reference for the API key.
   - `deployment_kind` is either `external_api` (the default for hosted providers) or
     `customer_hosted` (the default for vLLM and Ollama).
   - `max_classification` is the most sensitive data the endpoint may receive. External APIs
     default to `internal`; customer-hosted endpoints default to `restricted`.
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

## What the gateway does on every request

| Step | Behaviour |
|---|---|
| Access | `allowed_roles` on the alias. Agents need `agents_allowed`. |
| Rate and budget | Requests per minute per principal, including refused requests. Daily tokens and cost per user, from policy, or per agent. |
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
results are scanned when they are reported.

### Stopping agents

| Action | Effect |
|---|---|
| Revoke an agent | Its account is disabled, its tokens are revoked and its pending calls are rejected, in one transaction. |
| Kill switch | `PUT /ai/kill-switch {engaged: true, reason}` halts all agents in the organization: model calls get 423, tool calls are denied and pending calls are rejected. People are not affected. |
| Housekeeping | Runs every minute. Expires agents past their expiry and deletes their traces past retention. |
