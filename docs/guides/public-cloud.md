# Public cloud: AWS, Azure and Google Cloud

AETHERION connects to public cloud accounts with three first-party providers. Each one discovers
the account's compute, storage and network inventory and offers a small set of reversible
changes. Every change goes through the usual plan, approval, apply and verify cycle. Nothing is
ever deleted.

> **Honest status.** None of these providers has been run against a real cloud account.
> - **AWS** is tested against [LocalStack](https://github.com/localstack/localstack) 4.4, an
>   emulator that speaks the real EC2 and STS Query APIs (`TestLiveLocalStack`, also in CI).
> - **Azure** and **Google Cloud** are tested against **SIMULATED** services in the test files.
>   The fakes follow the documented APIs: Entra client-credentials tokens and Azure Resource
>   Manager with `api-version`, `nextLink` paging and `Azure-AsyncOperation`; the OAuth 2.0 JWT
>   bearer grant (with the RS256 signature checked) and Compute Engine v1 with aggregated lists,
>   `pageToken` and zone operations.
>
> Run each provider against a sandbox account or subscription before you trust it in production.

| | AWS (`aws`) | Azure (`azure`) | Google Cloud (`gcp`) |
|---|---|---|---|
| Credential (secret reference) | JSON `{"access_key_id", "secret_access_key", "session_token"?}`, optional `role_arn` / `external_id` for AssumeRole | Service principal client secret | Service account JSON key |
| Discovery | Account, region, VPCs, subnets, security groups (flags `open_to_internet`), instances, EBS volumes | Subscription, resource groups, VMs with power state, managed disks, virtual networks | Project, instances, persistent disks, networks, firewall rules (flags `open_to_internet`) |
| Power | `aws.set_instance_state` running / stopped | `azure.set_vm_power` running / deallocated / stopped | `gcp.set_instance_state` running / terminated |
| Snapshots | `aws.create_snapshot` (EBS) | `azure.create_disk_snapshot` (managed disk) | `gcp.create_snapshot` (persistent disk) |
| Provisioning | `aws.run_instance` (IMDSv2 required, idempotent ClientToken) | — | — |
| Scoping | `regions` | `resource_groups` | `zones` |
| Sovereign or private endpoints | `endpoint` | `authority_host`, `resource_manager` | `compute_endpoint`, `token_uri` |

## Least privilege

- **AWS**: `ec2:Describe*`, `sts:GetCallerIdentity`, and for changes `ec2:StartInstances`,
  `ec2:StopInstances`, `ec2:CreateSnapshot`, `ec2:RunInstances` and `ec2:CreateTags`. Prefer a
  role assumed with an external ID over long-lived user keys.
- **Azure**: Reader on the subscription, plus Virtual Machine Contributor and Disk Snapshot
  Contributor on the resource groups that changes may touch.
- **Google Cloud**: `roles/compute.viewer`, plus `roles/compute.instanceAdmin.v1` and
  `roles/compute.storageAdmin` for the operations.

The secret is stored only as a reference. It never appears in plans, events, evidence or API
responses.

## Plans you can trust

- Every plan reads the current state first: an instance already in the requested state, or a
  snapshot that already exists from the same disk, is a no-op.
- A snapshot name that was taken from a different disk is refused as a conflict.
- Stopping warns about what is lost: an ephemeral public IP, and on Google Cloud local SSD data.
  On Azure, "stopped" (powered off but not deallocated) warns that compute is still billed.
- Apply follows the cloud's long-running operation and then waits until the new state reads
  back. Verify reads it once more.

## Try it locally

```sh
scripts/test-targets.sh localstack   # LocalStack on 127.0.0.1:4566
go test -v ./providers/aws ./providers/azure ./providers/gcp
```

## Not yet covered

Managed Kubernetes (EKS, AKS, GKE), managed databases, object storage policies, IAM changes,
costs and billing, Azure managed identity, Google workload identity federation, and deleting
anything.
