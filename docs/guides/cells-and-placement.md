# Cells and tenant placement

A **cell** is a unit of isolation: every organization lives in exactly one, and every
tenant-owned row carries its `cell_id` (ADR-0003). The placement registry (CAP-TEN-016) records
what each cell is and where each organization lives. All endpoints here are for platform
administrators.

## Cells

`GET /api/v1/platform/cells` lists cells; `PUT /api/v1/platform/cells/{id}` registers or
updates one:

| Field | Meaning |
|---|---|
| `region` | Where the cell runs (free text, such as `eu-west`) |
| `residency` | Tags the cell satisfies, such as `eu` or `country:de` |
| `capacity` | Maximum organizations; `0` is unlimited |
| `status` | `active`, `draining` (keeps its tenants, takes no new ones) or `closed` |
| `database` | `local` when the cell shares this control plane's database, otherwise a name for its own |

Each cell reports `tenants`, `free_slots`, `accepting` and whether it is `this_cell` (the
control plane's `AETHER_CELL_ID`). New organizations are created in this control plane's
cell; creation is refused with 409 when that cell is draining, closed or full.

## Placement and residency

`GET /api/v1/platform/orgs/{org}/placement` shows the cell, the residency the organization
requires and the placement history (initial placement and every move with actor, reason and
rows moved). `PUT /api/v1/platform/orgs/{org}/residency` with `{"residency": ["eu"]}` sets the
requirement; it is refused while the current cell does not satisfy it.

## Moving an organization

Always plan first: `POST /api/v1/platform/orgs/{org}/placement/plan` with `{"to": "eu-2"}`
returns the rows per tenant table, the total, `blockers` and `warnings`, and whether the move
is `executable`. Blockers are:

- the target cell is not accepting (status or capacity);
- the target cell does not carry a residency tag the organization requires;
- the organization has jobs queued or running (let them finish or cancel them);
- either cell has its own database (`database` other than `local`).

`POST /api/v1/platform/orgs/{org}/placement/move` with `{"to": "eu-2", "reason": "..."}` re-plans
and, when nothing blocks, re-labels every tenant row with the new cell in one transaction,
updates the placement, appends to the history and audits `org.cell_moved`. The append-only,
hash-chained ledgers (audit log and change events) keep the cell each entry was written in:
they are history and are never rewritten. Data does not leave the database, so a move between
regions is a warning to check that the database's location satisfies the target.

Limits: moves between cells with different databases (copying a tenant's rows to another
database and switching routing) are not implemented; the plan reports them as blocked.
Workers are not yet pinned to cells, so a move changes placement and residency records, not
which workers run the organization's jobs.
