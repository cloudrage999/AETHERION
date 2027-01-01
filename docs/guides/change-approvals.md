# Change approvals and outcomes

What an approval covers, when it stops counting, and what AETHERION says when it does not know how
a change ended.

## An approval is for one plan

Every plan has a digest (`plan_digest`) over its target, its changes and its statements. An
approval is stored with that digest, and execution is held to it:

| Event | What happens |
|---|---|
| The target moved after approval | The worker plans again right before it applies. If the plan differs, nothing is run. The change goes back to planning with the new plan and is decided on again. |
| The target already reached the desired state | Nothing is run and the verifier confirms it. |
| The plan waited longer than 72 hours | The approval is not recorded and the change is planned again. |
| The connection was edited after planning | Same. Rotating the secret does not count as an edit. |
| A policy was tightened after planning | Policy is evaluated again at approval. It can deny the change or ask for more approvals, never fewer. |

Earlier approvals stay on record with `invalidated_at` and no longer count, so the same person may
approve the new plan. After three new plans the change fails with "nothing was executed" instead of
looping.

A small gap remains between the last plan and the apply call. Providers that can make the write
conditional on what they read should do so.

## Only people approve

The requester cannot approve their own change. Service accounts, their tokens and AI agents cannot
use any `*:approve` permission, whatever their role, because whoever manages a service account
could otherwise approve their own request through it. Use policy to let low-risk changes pass
without approval.

Two administrators who are really the same person are not detected. Review membership for that.

Somebody who is away can name a [stand-in](team-governance.md#stand-ins), who decides with their
role, but never on a request of their own or of the person they stand in for. An approved change may also wait for a
[maintenance window](team-governance.md#maintenance-windows).

## What is known about the apply step

`execution` is separate from `status`:

| Value | Meaning |
|---|---|
| `not_started` | Not dispatched |
| `not_executed` | It ended before the provider was asked to change anything: credentials, network policy or the fresh plan failed |
| `running` | Dispatched |
| `reported` | The provider said it finished. Only verification makes the change `succeeded` |
| `failed` | The provider returned a definite error. The target may be partially applied |
| `unknown` | The worker vanished, timed out or lost contact |

An `unknown` step is never retried and never called failed by guesswork. The verifier looks at the
target: in place means `succeeded`, with a note. Not in place is checked a second time a minute
later, because the step may have been slow, and then means `failed`.

## Idempotency keys

Repeating a request with the same `Idempotency-Key` returns the first change. Using the key for a
different request is refused with `409`.

Tests: `internal/api/change_integrity_e2e_test.go`, `pkg/provider/digest_test.go`.

## For provider authors

Two plans of the same request against the same state must have the same digest. Do not put times,
random names or live counters in `Statements` or `Changes`; put them in `Facts`, which the digest
leaves out. The shared provider test helpers plan twice and fail on a difference.
