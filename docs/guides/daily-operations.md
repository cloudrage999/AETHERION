# What needs attention, and change freezes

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

A freeze covers changes. It does not stop discovery, backups, remote sessions or data queries, and it
does not stop a change that is already executing. Declaring and ending a freeze are in the audit log.

## Keeping an installation tidy

- Lists of changes, workflow runs and evidence go on with `?before=<id of the last entry>`.
- Finished discovery runs are deleted after 30 days, like delivered events and ended sessions. Runs of
  changes, and failed events, stay.
- `/metrics` asks for a bearer token when `AETHER_METRICS_TOKEN` (or `AETHER_METRICS_TOKEN_FILE`) is set.
  Set it unless a proxy keeps the path private. `aetherd` warns at startup when it is open.

Tests: `internal/api/operate_e2e_test.go`.
