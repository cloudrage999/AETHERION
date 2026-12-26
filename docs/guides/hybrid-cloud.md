# Private and hybrid cloud orchestration

One fleet view and fleet actions across every compute connection: private clouds and
hypervisors (Proxmox VE, VMware vSphere, OpenStack, libvirt / KVM) and public clouds (AWS, Azure,
Google Cloud). AETHERION does not add another control path to your clouds. Each fleet action
becomes an ordinary change on each machine's own connection, so it passes through change
policy, approvals, apply in a worker and independent verification like any other change.

## Fleet view

```http
GET /api/v1/orgs/{org}/hybrid/machines?cloud=private&power=running
```

Each machine has `cloud` (`private` or `public`), `provider`, `power` (`running`, `stopped` or
`other`, with the provider's own value in `power_raw`), `region` (region, zone, location or
Proxmox node when known), governance `residency`, the fleet `actions` it supports and
`observed_at`. Power states are as of each connection's last discovery. The `summary` counts
machines by cloud, provider and power.

Filters: `cloud`, `provider`, `region`, `power`, `name_prefix`.

## Fleet actions

```http
POST /api/v1/orgs/{org}/hybrid/actions
{"action": "stop", "selector": {"cloud": "private", "name_prefix": "ci-"}, "environment": "development", "dry_run": true}
```

| Action | What each machine gets |
|---|---|
| `start` | the provider's power operation with its running state |
| `stop` | the provider's power operation: a guest shutdown where the provider supports one. `force: true` powers off vSphere and Proxmox machines and forces libvirt domains off. Azure stops deallocate, so compute is no longer billed |
| `snapshot` | a machine snapshot where the provider has one (Proxmox, vSphere, OpenStack image). AWS, Azure, Google Cloud and libvirt snapshot disks instead, so those machines are reported `unsupported` with a pointer to the disk snapshot operation |

Guard rails:
- An empty selector is refused, so an action never targets the whole fleet by accident.
- One action takes at most 50 machines.
- A machine already in the requested power state gets no change (`already`).
- `dry_run` shows each operation and its parameters without creating anything.
- `environment` defaults to `production`, so policy and approvals apply unless you say otherwise.

The response lists every machine with its outcome: `change_created` (with `change_id`),
`would_create`, `already`, `unsupported` or `invalid` (for example, discovery has not recorded
the resource group a machine needs).

## How it is tested

- `TestHybridFleet` runs end to end on a private cloud: vCenter as vcsim, VMware's simulator from
  govmomi, over HTTPS. It discovers the fleet, refuses a graceful stop where VMware Tools are
  not running, force-stops a machine through the change pipeline and checks it is really off.
- `TestMappingMatchesProviders` checks every operation and parameter that the fleet uses
  against the registered providers' declarations.
- `TestMachines` maps one machine per provider in the shape its discovery records.

The public cloud providers themselves are tested against LocalStack (AWS) and SIMULATED
services (Azure, Google Cloud). See [Public cloud](public-cloud.md).

## Not yet covered

Placing new workloads across clouds, live migration between clouds, and fleet-wide scheduling
(for example, stop at night and start in the morning) are not built. Recurring schedules can be
built today with automations that call the fleet action endpoint.
