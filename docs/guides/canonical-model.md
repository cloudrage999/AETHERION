# The canonical resource model

Everything AETHERION knows is available as an entity of one canonical model, whatever it
came from: the platform's own records (projects, releases, incidents, evidence, …) and the
resources providers discover (hosts, clusters, databases, topics, …).

```
GET /api/v1/orgs/{org}/canonical/kinds              every kind, its sources and counts
GET /api/v1/orgs/{org}/canonical/kinds/{kind}?limit=100
```

Each item has a canonical id (`aeth:<kind>:<source table or entity>:<id>`), its kind, name,
source, source id and the time it was last true (created, observed or started). Nothing is
copied: a kind reads its sources when asked.

## Kinds

The 52 kinds of the product specification's resource model (Organization, Tenant, Team, User,
Agent, Project, Product, Service, Repository, Branch, Commit, PullRequest, Task, Pipeline,
Build, TestRun, Artifact, Release, Deployment, Environment, ProviderAccount, Region, Network,
Subnet, Host, VM, Cluster, Namespace, Workload, Database, Schema, Table, Cache, Topic, Queue,
API, Certificate, SecretReference, Dashboard, Alert, Incident, Backup, Migration, Workspace,
Blueprint, Workflow, Approval, Policy, Extension, License, CostRecord, Evidence) plus AIModel,
GPUResource, Dataset and ContractReference.

Some kinds have several sources. For example:

| Kind | Sources |
|---|---|
| Host | SSH hosts, Ansible, Nagios and Zabbix hosts, Redfish systems, IPMI chassis, Kubernetes nodes |
| VM | SSH hosts whose hardware identifies a hypervisor (KVM, QEMU, VMware, VirtualBox, cloud) |
| GPUResource | Kubernetes nodes advertising `nvidia.com/gpu`, `amd.com/gpu` or `gpu.intel.com/*`, and GPU offerings |
| PullRequest | preview environments opened from pull requests, and work items linked to pull requests |
| ContractReference | references recorded with resource commitments, and order or account references on resource requests |
| SecretReference | secret names (never values) |

`GET /canonical/kinds` returns the full list with every source.

## Limits

- A kind with no data yet reports zero; GPUResource and VM in particular need a GPU node or a
  virtual machine to be discovered.
- The model is read-only. Entities are changed through their own APIs.
- License is platform-wide: every organization sees the installed platform licenses.

## Tested

`TestCanonicalModel` (`internal/api/canonical_e2e_test.go`) queries every source of every kind
against a migrated database (a broken source fails the test), checks the canonical ids, and
checks platform records and discovered entities are populated. `TestGPUCount` covers how GPU
capacity is read from Kubernetes nodes.
