# Virtual machines with libvirt / KVM

The `libvirt` provider (CAP-INT-010) connects to `libvirtd` over its RPC protocol with a
pure-Go client, so the worker needs no libvirt libraries. Virtual machine provisioning and
lifecycle (CAP-INF-003) go through the normal change pipeline: plan, policy, approval, apply
in the worker, and independent verification.

## Connect

```json
{"name": "kvm-1", "provider": "libvirt", "config": {"host": "kvm1.internal", "port": 16509, "uri": "qemu:///system"}}
```

Only the TCP transport is supported today. libvirtd's TCP listener has no encryption, so keep
it on a management network or behind a tunnel, and restrict it with `auth_tcp`/SASL or
firewalling to the worker. TLS and SSH transports are planned.

## What is discovered

| Entity | Attributes and state |
|---|---|
| `libvirt.host` | hostname, hypervisor and libvirt versions, CPU model, CPUs, memory |
| `libvirt.domain` | UUID, vCPUs, memory, whether AETHERION created it; state (running, shutoff, paused, ...) and autostart |
| `libvirt.storage_pool` | active, capacity, allocation, available bytes |
| `libvirt.volume` | path; capacity and allocation |
| `libvirt.network` | bridge; active |

Relationships: the host contains pools and networks and hosts domains, pools contain
volumes, domains *use* volumes (from their disk sources) and are *connected to* networks.

## Operations

| Operation | Risk | What it does |
|---|---|---|
| `libvirt.create_vm` | medium | Creates `<name>-root.qcow2` (thin, optionally a qcow2 overlay on `base_volume`), defines the domain (`kvm` when the host offers it, otherwise `qemu`/TCG) with an optional virtio NIC on a libvirt network, and starts it. Verification checks state, memory, vCPUs, root disk and NIC. |
| `libvirt.set_power` | medium | `running` starts; `shutoff` asks the guest to shut down (ACPI) and waits up to `timeout_s`; `off` forces it off (the plan warns). |
| `libvirt.delete_vm` | high (destructive) | Forces off, undefines, and deletes only the volumes AETHERION created for it (listed in the domain metadata). A base image is never deleted. |

Domains AETHERION did not create are discovered but never changed: every change checks the
`https://aetherion.dev/libvirt/1` metadata element that `create_vm` writes.

## Migrating machines between hosts

`/orgs/{org}/vm-migrations` (CAP-MIG-023) moves named machines from one libvirt connection to
another, cold, with the same lifecycle as the other repository migrations:

1. **Sync** (a worker pass): for each machine, every disk volume and its backing images
   (base first) are streamed from the source through the worker into the pool of the same
   name on the target, then hashed there to check the copy. The machine is defined on the
   target from its source definition (same name, UUID, MAC addresses and disk paths), with a
   marker naming the source. It is **not started**. Later passes copy only volumes whose hash
   changed.
2. **Verify**: every volume must hash the same on both hosts, the definitions must match, and
   the source must be shut off. A running source holds cutover back.
3. **Cutover**: requested after a clean verification and approved by a second person, which
   writes an evidence bundle. Start the machine on the new host with `libvirt.set_power`.

Guards: the source is never modified; a target machine of the same name that this migration
did not create is never replaced; a backing image that differs on the target is an error, not
overwritten; the target machine must be shut off for another pass; both pools must keep
volumes at the same path (qcow2 overlays name their backing file by path); the networks the
machine uses must exist on the target. Copies of a running source are reported as
crash-consistent at best.

Limits: cold migration only (no live migration), volumes up to 256 GiB each through the
worker's temporary space, disks must be file or pool volumes, and a whole volume is copied
when it changed (no block-level delta). Tested between two libvirt 10 hosts in containers.

## Test target

`scripts/test-targets.sh libvirt` builds an Ubuntu 24.04 image with libvirt 10 and QEMU 8.2,
runs it privileged in its own network namespace with TCP published on 127.0.0.1:16509, and
creates a directory pool and the NAT network `default`. It also starts a second host on
127.0.0.1:16510 for the migration tests. Without `/dev/kvm`, QEMU emulates the
guest CPU (TCG); the live test checks that the guest's CPU time grows, so the machine really
runs.

## Limits

* No guest operating system installation or configuration; supply a prepared base image.
* Snapshots, live migration, hot-plug and autostart changes are not supported (cold
  migration is, above).
* Graceful shutdown was not exercised in tests (the test guest has no operating system).
* Proxmox VE, vSphere and OpenStack are separate, still planned providers.

## Proxmox VE (`proxmox`, CAP-INT-007)

The `proxmox` provider uses the Proxmox VE REST API (`/api2/json`) with an API token.

```json
{"provider": "proxmox", "config": {"url": "https://pve.example:8006", "token_id": "aetherion@pve!automation",
 "ca_cert": "-----BEGIN CERTIFICATE-----…", "nodes": ["pve1", "pve2"]}, "secret_ref": "secret://pve-token"}
```

Give the token only what its operations need: `VM.PowerMgmt`, `VM.Snapshot`, `VM.Clone`,
`Datastore.AllocateSpace` and `VM.Audit`. `nodes` (optional) limits changes to guests on those
nodes. Discovery covers the cluster version, nodes, VMs, containers, templates and storage, with
node-to-guest relationships.

| Operation | What it does | Guards |
|---|---|---|
| `proxmox.set_power` | Starts a guest, or stops it (guest shutdown with a timeout by default, or a hard stop) | Templates, locked guests (a backup or migration running) and other nodes are refused |
| `proxmox.create_snapshot` | Takes a named snapshot, optionally with RAM state (VMs only) | Name `current` is reserved |
| `proxmox.delete_snapshot` | Deletes a named snapshot | Destructive; cannot be rolled back |
| `proxmox.clone_template` | Creates a stopped VM from a template (full clone by default), on another node if asked | Only templates; an existing VM with the name is a no-op |

Every change is a Proxmox task (UPID). AETHERION follows the task to its end and reports
Proxmox's own exit status when it fails. Guests are never deleted.

**Tested only against a simulated API.** `TestSimulatedProxmox` reproduces the documented paths,
form bodies, token header and tasks. No real Proxmox host has been used: Proxmox VE is a full
operating system with no container image, so neither the development workspace nor GitHub's
runners can host one.

## VMware vSphere (`vsphere`, CAP-INT-008)

The `vsphere` provider uses the vSphere Web Services API (through govmomi) against vCenter or a
single ESXi host.

```json
{"provider": "vsphere", "config": {"url": "https://vcenter.example", "user": "aetherion@vsphere.local",
 "ca_cert": "-----BEGIN CERTIFICATE-----…", "vm_prefix": "app-"}, "secret_ref": "secret://vcenter-password"}
```

Certificates are always verified. Give a private CA with `ca_cert`, and `tls_server_name` when
the certificate names another host. `vm_prefix` (optional) limits changes to machines whose names
start with it. Discovery covers the vCenter version, datacenters, clusters, hosts (connection,
power and maintenance state), datastores, machines and templates, with host-to-machine and
machine-to-datastore relationships.

| Operation | What it does | Guards |
|---|---|---|
| `vsphere.set_power` | Powers on, suspends, or stops: guest shutdown through VMware Tools (default, waits up to `timeout_s`) or a power-off | Graceful shutdown is refused when Tools are not running; templates are refused |
| `vsphere.create_snapshot` | Takes a named snapshot, optionally with memory or quiesced | A memory snapshot needs a running machine |
| `vsphere.delete_snapshot` | Deletes one named snapshot and consolidates disks | Refused when several snapshots share the name |
| `vsphere.clone_template` | Creates a powered-off machine from a template, in the template's folder and its host's resource pool, optionally on another datastore | Only templates; an existing machine with the name is a no-op |

Machines are never deleted.

**Tested against vcsim**, the vCenter simulator VMware publishes with govmomi, over HTTPS with
its certificate pinned (`TestVCSim`). vcsim models the API, but it is not a real vCenter or ESXi.
No real vSphere has been used.

## OpenStack (`openstack`, CAP-INT-009)

The `openstack` provider signs in to Keystone v3 and uses the service catalog to reach Nova,
Glance, Neutron and Cinder.

```json
{"provider": "openstack", "config": {"auth_url": "https://keystone.example:5000/v3", "region": "RegionOne"},
 "secret_ref": "secret://openstack-appcred"}
```

The preferred secret is an application credential
(`{"application_credential_id": …, "application_credential_secret": …}`), which is scoped to one
project and can be revoked. A password works too, with `username`, `project` and `domain` in the
config. `interface` picks public (default), internal or admin endpoints.

| Operation | What it does | Guards |
|---|---|---|
| `openstack.set_power` | Starts a SHUTOFF server or stops an ACTIVE one, then waits for the new status | Servers in other states (ERROR, BUILD, RESIZE…) are refused |
| `openstack.create_image` | Snapshots a server to a Glance image and waits until it is active | An image with the name is a no-op; a running server is flagged as crash-consistent |
| `openstack.create_server` | Boots a server from an image and flavor on a network, then waits for ACTIVE | The flavor, image and network must exist and the image must be active. A build that fails reports Nova's fault. An existing server with the name is a no-op |

Discovery covers the project's servers (status, flavor, addresses), flavors, images, networks and
volumes, with volume attachments. Nothing is ever deleted.

**Tested only against a simulated cloud.** `TestSimulatedOpenStack` reproduces Keystone tokens
and the catalog, plus the Nova, Glance, Neutron and Cinder calls used. No real OpenStack has been
used.
