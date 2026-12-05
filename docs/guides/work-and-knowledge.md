# Work, collaboration and knowledge

## Work items

Items are epics, stories, tasks, bugs, issues and changes, keyed `PREFIX-N` (set the prefix with
`PUT /work/settings`). Stories and tasks can belong to an epic, a milestone and a sprint. Items
carry estimates, dates, labels, an assignee and links to services.

- **Dependencies**: `PUT /work/items/{key}/dependencies/{dep}`. Cycles are refused, and an item
  cannot move to `done` while something it depends on is open.
- **Board**: status columns with counts and points. `POST /work/items/{key}/move` reorders an
  item (`after`/`before`) and moves it between columns.
- **Roadmap**: epics with their own dates, or dates derived from their children, plus progress.
- **Gantt**: dated items, dependencies, the critical path (the longest chain of dependent work),
  and items that start before a dependency ends.
- **Sprints**: one active sprint per project. Closing a sprint carries unfinished items to a
  planned sprint or back to the backlog. Velocity is the mean of the last three closed sprints.

## Collaboration

- **Comments** support `@email` mentions. Mentioned members and the assignee get an inbox
  notification. Authors can edit their own comments.
- **Decisions** (`kind: decision`) are immutable and form the organization's decision log
  (`GET /work/decisions`).
- **Approvals** go to a named member. You cannot approve your own request; only the approver
  decides, and only the requester can withdraw.
- **Attachments** are stored with their SHA-256, up to 10 MiB each. HTML, SVG and script uploads
  are stored as `application/octet-stream` and served with `Content-Security-Policy: sandbox`, so
  they never render in the browser.
- **Traceability**: explicit links (commit, pull request, run, artifact, release, deployment,
  incident, resource, change, API, doc, URL), plus the commit-to-deployment trace of the item's
  key from the developer portal.

## Knowledge center

Docs, runbooks, ADRs, procedures and postmortems are versioned. Every content change is a new
version, and `base_version` refuses a stale edit. Restricted documents list who may read them
(`role:operator`, `user:<id>`). The owner and admins always can. Restricted documents are left
out of lists and search for everyone else, and `GET` returns 404 to them. Search is
full-text with highlighted snippets, and `review_overdue=true` lists documents past their
review date.

- `GET /knowledge-export/mkdocs` returns an MkDocs project (`mkdocs.yml` plus Markdown with front
  matter) holding the published documents the caller can read.
- `POST /knowledge-import` takes Markdown files from a docs repository. Front matter is
  optional, and the slug defaults to the file name. Changed files become new versions; nothing is deleted.

## Connectors

| kind | sends | inbound |
|---|---|---|
| `slack`, `mattermost`, `teams` | `{text}` messages (Teams as a MessageCard) for the chosen topics | no |
| `pagerduty` | Events API v2 (trigger, acknowledge, resolve; routing key from `secret_ref`) | no |
| `opsgenie` | Alert API body with `Authorization: GenieKey` | no |
| `jira` | a body for a Jira Automation incoming-webhook rule | Jira issue webhooks |
| `servicenow` | a body for a Scripted REST endpoint (correlation id, state) | business-rule payloads |
| `generic` | `{source, message}` | `{key, title, status, ...}` |

Topics are `item` (work item changes), `change` (platform change status, from
`change.status_changed`) and `incident` (`incident.*`). Deliveries are stored in an outbox and sent
every 10 seconds. Failures back off exponentially, and a delivery goes dead after 8 attempts or
on a 4xx response; `POST /work/connectors/{id}/retry` requeues dead ones. Outbound calls carry
`X-Aetherion-Signature: sha256=HMAC(secret, timestamp + "." + body)`.

Inbound updates go to `POST /api/v1/hooks/work/{connector_id}`, signed with
`X-Hub-Signature-256` using the inbound secret. Each one creates or updates the item linked to
the external key, and a deleted issue cancels its item. Updates that arrive this way are never
echoed back out.

By default, connector URLs that resolve to private or loopback addresses are refused. Set
`AETHER_PM_ALLOW_PRIVATE_URLS=true` for on-premises tools.

Tests use local HTTP receivers, so the payload shapes follow each vendor's documented API but
have not been exercised against the vendor services themselves.
