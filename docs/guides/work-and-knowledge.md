# Work, collaboration and knowledge

The **Work** page has the board (drag a ticket to another column), a filtered list, sprints
and milestones, and the sign-offs waiting for you.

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

## Migrating from Gitea or Forgejo

`POST /api/v1/orgs/{org}/work/imports` moves a repository's project work into AETHERION
(CAP-MIG-031). It needs a `git` connection to the forge whose token can read the repository,
and the `work:manage` permission.

```json
{
  "connection_id": "<git connection>",
  "repository": "acme/shop",
  "dry_run": true,
  "options": {
    "user_map": {"alice": "<AETHERION user id>"},
    "type_labels": {"kind/incident": "issue"},
    "doc_prefix": "shop"
  }
}
```

A worker reads the forge through the connection's credentials; the control plane only maps
the export:

| Forge | AETHERION |
|---|---|
| Milestone | Milestone with the same name (reused when one exists), due date and closed state |
| Issue | Work item linked by `ext_system` `gitea` and `ext_key` `owner/repo#n`, with `ext_url` |
| Label `bug`, `enhancement`/`feature`, `epic` (or your `type_labels`) | Item type bug, story, epic; otherwise task |
| Label `priority/critical`, `high`, `medium`, `low` (also `p0`..`p3`) | Priority p0..p3 |
| Open / closed | `todo` / `done` |
| Assignee | The user in `user_map`; unmapped logins are listed in the report |
| Comment | Comment with its original time, author `import:gitea/<login>`; nobody is notified and no mentions resolve |
| Wiki page | Published knowledge-center document `<doc_prefix>-<page>`; later changes become new versions |

Every run produces a report with created, updated and unchanged counts for milestones,
items, comments and pages, the unmapped users, conflicts (for example a document slug that
already exists and was not created by an import), truncations and warnings, plus the SHA-256
of the export it was computed from, saved as evidence. A dry run computes the same report and
writes nothing. Running again updates items whose issue changed and adds only new comments,
so an import can be repeated during a transition period and once more at cutover.

Limits: Gitea and Forgejo API only (not GitLab or GitHub); pull requests, attachments,
reactions, issue dependencies and time tracking are not imported; at most 5,000 issues, 500
comments per issue and 1,000 wiki pages per run, each body at most 256 KiB (cuts are marked
and reported). Gitea 1.22 serves wiki pages through its API only from the wiki's `master`
branch; when it cannot read an existing wiki the report carries a warning instead of silently
importing no pages.
