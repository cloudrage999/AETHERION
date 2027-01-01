# Global management and cells

AETHERION scales out as **cells**. A cell is a complete installation: its own PostgreSQL, its
own master key, its own workers and its own audit chain. Tenants live in exactly one cell.
A **global management plane** keeps a directory of cells and sends each user to the cell that
serves their organization.

Two deployment profiles use it:

- **managed-cell** (CAP-DPL-007): the operator runs every cell, for example one per region or
  per residency zone, and the global plane.
- **hybrid-global** (CAP-DPL-008): the operator runs the global plane and some cells, and
  customers run their own cells in their own infrastructure. A customer cell's data, keys,
  secrets and workers never leave the customer.

## How it works

```
 browser ──► global plane: GET /api/v1/directory/route/{org} ──► https://<cell>/orgs/{org}
                 ▲
                 │  POST /api/v1/directory/report (outbound, cell token)
   ┌─────────────┴───────────┬───────────────────────────┐
 managed cell eu-1      managed cell us-1        customer cell (on-premises)
 (own DB, keys, workers) (own DB, keys, workers) (own DB, keys, workers)
```

- **Cells connect out; the plane never connects in.** A cell posts a report every
  `AETHER_DIRECTORY_EVERY` (default one minute). A customer cell needs no inbound firewall rule
  for the global plane, and the plane holds no credentials for any cell.
- **The report has no tenant data:** organization slugs (so the plane can route sign-ins),
  version, readiness and the number of workers seen in the last two minutes. The plane stores
  the slugs as routes and keeps only counts in the stored report.
- **Each cell has its own report token**, shown once at registration and stored hashed. A
  cell's token cannot report for another cell, and a cell cannot take over an organization
  another cell already reports: such slugs are listed back as conflicts and not routed. A name
  that no cell reports goes to the first cell that does, so register only cells you trust. If a
  token may have been copied, replace it with `POST …/cells/{id}/token`.
- **A cell in trouble keeps its organizations.** A `degraded` report does not change any route, and
  a report older than the last one is refused.
- **Health:** `reporting`, `degraded` (the cell reported but its own database checks failed),
  `stale` (no report for five minutes), `never_reported`, or `retired`.
- **Retiring** a cell drops its routes and refuses its later reports.

Inside one installation, tenants can also be placed on and moved between cells that share or
split the database (see `PUT /api/v1/platform/cells/{id}` and the placement endpoints,
CAP-TEN-016). The directory is for cells that are separate installations.

## Set up

On the global plane, as a platform administrator:

```sh
aeth api POST /api/v1/platform/directory/cells \
  '{"id":"eu-1","kind":"managed","region":"eu-west","residency":["eu"],"public_url":"https://eu-1.example.com"}'
# answer includes "report_token" once: store it in the cell's secret store
```

`kind` is `managed` or `customer`. `public_url` must be the cell's `https://` address.

On the cell, set:

| Setting | Value |
| --- | --- |
| `AETHER_DIRECTORY_URL` | the global plane's `https://` address (plain `http` only to a loopback address) |
| `AETHER_DIRECTORY_TOKEN_FILE` (or `AETHER_DIRECTORY_TOKEN`) | the report token |
| `AETHER_DIRECTORY_EVERY` | report interval, at least `10s` (default `1m`) |
| `AETHER_CELL_ID` | the id registered on the plane |

With the Helm chart: `config.directoryUrl`, and key `directory-token` in the chart's secret
(`secrets.directoryToken`, or your `existingSecret`). On bare metal, add the token as a systemd
credential like the other secrets. Only the replica that holds the scheduler lease reports.

## API

| Method and path | Who |
| --- | --- |
| `GET /api/v1/platform/directory/cells` | platform administrators |
| `POST /api/v1/platform/directory/cells` | platform administrators |
| `GET /api/v1/platform/directory/cells/{id}` | platform administrators (with the change history) |
| `POST /api/v1/platform/directory/cells/{id}/token` | platform administrators (new report token; the old one stops working) |
| `POST /api/v1/platform/directory/cells/{id}/retire` | platform administrators |
| `POST /api/v1/directory/report` | cells, with their report token |
| `GET /api/v1/directory/route/{org}` | public, answers 404 alike for unknown and retired organizations |

## What is tested

`TestGlobalDirectory` (internal/api) runs a global plane, a managed cell and a customer cell as
three separate installations with three databases, in one process. The cells report with the
real reporter over HTTP. It checks token isolation, the takeover refusal, routing, degraded and
stale health, that no token or organization list is stored or shown, and retirement.
`TestCellReportingValues` checks the chart wiring. Not tested: cells on separate hosts or
networks, and a real browser sign-in following the route.
