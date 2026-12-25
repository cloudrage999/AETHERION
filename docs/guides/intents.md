# Intents: from sentences to executed plans

An intent says what should exist. AETHERION compiles it into a plan, checks the plan against
the platform as it is, and runs it through the same paths a person would use by hand.

## Write an intent

```json
POST /api/v1/orgs/{org}/intents
{"document": {"name": "shop-up", "steps": [
  {"id": "env", "kind": "environment",
   "with": {"name": "shop-test", "type": "test", "blueprint": "intent-app",
            "bindings": {"platform": "<connection id>"}, "ttl_hours": 48}},
  {"id": "budget", "kind": "budget",
   "with": {"environment": "${env.id}", "amount": 300, "currency": "EUR", "enforce": true}},
  {"id": "schema", "kind": "change", "after": ["budget"],
   "with": {"connection_id": "<id>", "operation": "postgres.create_schema",
            "params": {"database": "app", "schema": "shop"}}}]}}
```

| Kind | Fields | Runs as |
|---|---|---|
| `environment` | `name`, `type`, `blueprint`, `blueprint_version`, `bindings`, `inputs`, `ttl_hours` | an environment install (its resource changes go through change policy) |
| `budget` | `environment`, `amount`, `currency`, `period`, `enforce` | the environment's budget guardrail |
| `change` | `connection_id`, `operation`, `params`, `environment`, `title` | a change through the change pipeline (plan, policy, approval, apply, verify) |

A string can refer to an earlier step's output as `${step.field}`: `id` and `name` of an
environment, `id` of a change or budget. A reference is also a dependency; `after` adds more.

## Compile

Compiling runs nothing. It checks:

- step ids, kinds and fields, and that every reference points to an output of another step;
- that there is no dependency cycle, and orders the steps in levels (one level can run together);
- that each blueprint is published and each bound connection exists;
- that each change's connection exists and its provider has the operation, with every
  required parameter set and no unknown parameter.

The result lists each step's checks, summary and permissions, the permissions of the whole
plan, and a digest of the document.

## Execute

`POST …/intents/{id}/execute` runs the plan as the caller. The caller needs every permission
the plan lists, and the document is compiled again first, so a blueprint retired or a
connection removed since compiling stops it. A step starts when all its dependencies have
succeeded. A failed step (for example a change that fails its plan) stops the plan: the
steps not started are `skipped`. An intent runs once. The outcome is an evidence bundle
(`intent_execution`) with the digest, the plan and every step's target and status.

## From sentences

```
POST /api/v1/orgs/{org}/intents/parse
{"name": "shop-up", "text": "Create a test environment named shop-test from blueprint intent-app for 2 days, bind platform to sim, with a budget of 300 EUR enforced. Then create a schema shop in database app on appdb"}
```

The parser uses fixed patterns, not a model, so the same text always gives the same document.
It understands:

- `create|install|set up|spin up|provision a <type> environment named <name> from blueprint <bp> [version <v>]`,
  with `for <n> hours|days`, `bind <binding> to <connection>` and `input <key>=<value>`;
- `[a] [monthly] budget of <amount> <currency> [enforced]` (on the environment created just
  before, or `on <environment name>`);
- `create a schema <schema> in database <db> on <connection>`;
- `run <provider.operation> on <connection> with key=value …`.

Sentences are split on full stops, semicolons, new lines and "then"; each becomes a step after
the previous one. Connection names are resolved to ids. Every clause comes back as
`understood` (with the steps it made) or `unrecognised` (with the reason, such as an unknown
connection). Parsing never runs anything: review the document, then compile and execute it.

## Limits

- Three step kinds. Other platform actions are not yet expressible as intent steps.
- Execution is sequential per dependency chain; there is no rollback of steps that already
  succeeded when a later one fails (each change keeps its own rollback).
- The plain-language parser is pattern based; it does not understand free-form requests.
  An optional AI front end could produce the same structured document, but none is needed.

## Tested

`internal/api/intent_e2e_test.go` (`TestIntents`): parsing with understood and unrecognised
clauses, compile errors (cycle, missing parameter, unknown operation, bad reference, missing
blueprint), the permission check at execution, an environment, its budget and a real
PostgreSQL schema created in order, evidence, and a failing step that skips the next one.
`internal/intent/nl_test.go` covers the patterns.
