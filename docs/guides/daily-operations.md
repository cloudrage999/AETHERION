# What needs attention, change freezes and undo

## Needs attention

`GET /api/v1/orgs/{org}/attention` and the console page **Needs attention** collect what waits for
the signed-in person:

- **decide**: requests they may decide. A change they requested, already decided on, or that needs a
  role they do not have is not listed here.
- **waiting**: their own requests that someone else decides.
- **fix**: open incidents, changes of the last 14 days that failed or whose outcome is unknown,
  failed environments, connections that cannot be read or were read only in part, and backup
  policies whose last backup failed. A change leaves the list when the same change succeeds later.

Nothing is stored. Entries come from the module that owns them and disappear when they are dealt
with there. Sources the person may not read are left out. Each source lists its 20 oldest entries
and counts all of them. Delivery stages that wait for a gate and self-service runs are not part of it
yet.

## Change freezes

An admin or owner declares a freeze under **Governance**, or with
`POST /api/v1/orgs/{org}/change-freezes`, for some environments or all, for at most 90 days.

While it is in force, policy rule `R030-change-freeze` holds every change to those environments for
an admin or owner, who must say in the comment why it cannot wait. This includes changes that policy
would otherwise approve by itself, changes planned before the freeze, and the teardown of
environments. Separation of duties still applies. Nothing is denied, so an emergency fix stays
possible, and a change that waited can be approved as usual after the freeze.

A freeze covers changes and the cutovers of migrations. It does not stop discovery, backups, remote sessions or data queries, and it
does not stop a change that is already executing. Declaring and ending a freeze are in the audit log.

To say when changes may start at all, use [maintenance windows](team-governance.md#maintenance-windows).

## Undoing a change

A finished change has an **Undo** button. It first shows what would be done: the operation and the
values it would put back, taken from the state that the plan recorded before the change. Asking for
it opens a new change, which is planned against the real target, checked by policy, approved where
that is needed, and verified. An undo can be undone in the same way.

- If the same target was changed again since, you see those changes and have to confirm, because
  undoing takes their effect away too. Undo the newest change first if that is what you mean.
- Undoing something that was created deletes it. The console says so, and policy treats it like any
  other deletion.
- Some changes have no undo, such as dropped data, commands, pipelines and released versions. The
  console then shows how the provider says it is undone by hand, if there is a way.
- Changes that are steps of an environment, a failover or a migration are undone there.

The API is `GET` and `POST /orgs/{org}/changes/{id}/undo`. Providers declare undo in
`OperationSpec.Undo`; a test checks every declaration against the operations it refers to.

## Testing a connection

**Test connection**, when you add or edit a connection, lets a worker reach the system and sign in
with what is in the form. Nothing is saved, apart from a credential you typed, and nothing is read
into the inventory. A passed test means that the address, the certificate and the credential work.
It does not mean that the account may do everything you plan: discovery and change plans show that.

## Keeping an installation tidy

- Lists of records (changes, runs, incidents, alerts, tickets, transfers, findings and about 70
  others) go on with `?before=<id of the last entry>`; `api/openapi.yaml` marks each one. A page
  shorter than `limit` is the last. The console shows "Load more" under these lists. Advisories
  use their public id, and the files of a folder migration go on with `?after=<path>`.
- Still cut off at a fixed number, because they hold settings or search results rather than
  records: blueprints, published APIs, component search (500), change freezes (100), budget
  alerts and document search (200). Narrow them with their filters.
- The ticket board shows the first 200 tickets of each column; its counts cover all of them.
- Finished discovery runs are deleted after 30 days, like delivered events and ended sessions. Runs of
  changes, and failed events, stay.
- `/metrics` asks for a bearer token when `AETHER_METRICS_TOKEN` (or `AETHER_METRICS_TOKEN_FILE`) is set.
  Set it unless a proxy keeps the path private. `aetherd` warns at startup when it is open.

Tests: `internal/api/operate_e2e_test.go`.
