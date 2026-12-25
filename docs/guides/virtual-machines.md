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

## Test target

`scripts/test-targets.sh libvirt` builds an Ubuntu 24.04 image with libvirt 10 and QEMU 8.2,
runs it privileged in its own network namespace with TCP published on 127.0.0.1:16509, and
creates a directory pool and the NAT network `default`. Without `/dev/kvm`, QEMU emulates the
guest CPU (TCG); the live test checks that the guest's CPU time grows, so the machine really
runs.

## Limits

* No guest operating system installation or configuration; supply a prepared base image.
* Snapshots, live migration, hot-plug and autostart changes are not supported.
* Graceful shutdown was not exercised in tests (the test guest has no operating system).
* Proxmox VE, vSphere and OpenStack are separate, still planned providers.
