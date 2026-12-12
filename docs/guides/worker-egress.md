# Worker egress controls

Workers are the only part of AETHERION that connects to your systems, so they are where
network egress is controlled (CAP-SEC-018). There are two layers, and production should use
both: the worker process refuses destinations itself, and the network refuses them again.

## In the worker process

`aeth-worker` installs an egress policy before any provider runs:

| Variable | Meaning |
|---|---|
| `AETHER_WORKER_EGRESS_ALLOW` | Comma-separated CIDRs or addresses. When set, providers may connect **only** there. |
| `AETHER_WORKER_EGRESS_DENY` | CIDRs that are always refused, even inside the allowlist. |

Without an allowlist, everything is permitted except cloud instance metadata and link-local
addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`), "this network"
and multicast, and the worker logs a warning at start. An explicit allowlist entry overrides
those defaults; a deny entry overrides everything.

The policy is enforced twice:

* **Preflight.** Before a job fetches its credential, the worker resolves every host its
  connection names (`host`, `url`, `server`, `endpoint`, `brokers`, ...) and refuses the job if
  any address is outside the policy. The credential is never handed out for a refused
  destination.
* **At dial time.** Provider clients connect through a dialer hook that checks the address
  actually being connected to, after DNS resolution, so a name that later resolves somewhere
  else (DNS rebinding) is still refused.

A refusal fails the job permanently, without retries, with the error code `egress_denied`.

Dial-time enforcement covers every provider that opens its own connections: PostgreSQL,
MySQL, SQL Server, MongoDB, Redis, Kafka, ClickHouse, RabbitMQ, S3, WebDAV, SMB, SFTP, SSH,
pgBackRest (over SSH), Kubernetes, Helm (API server and chart registry), OCI registry, Docker
(TCP), Redfish, PowerDNS, k6 HTTP benchmarks, and the REST-based providers (Grafana, Loki,
Tempo, Jaeger, Alertmanager, Jenkins, Pulsar, OpenFGA, Zabbix).

**Not covered at dial time:** providers that run an external program (OpenTofu, Ansible,
restic, the k6 binary). Their connection hosts get the preflight check, but the programs can
connect anywhere their own configuration says (an Ansible inventory, a Terraform provider).
Contain them with the network layer below.

Behind an HTTP proxy (`HTTPS_PROXY`), HTTP providers connect to the proxy, so the dial check
sees the proxy's address: allow it, and enforce destinations at the proxy.

## In the network

The Helm chart gives workers a NetworkPolicy that allows egress only to `aetherd` and cluster
DNS. Nothing else is reachable until you list it:

```yaml
worker:
  egress:
    cidrs: [10.20.0.0/16, 192.168.50.10/32]   # also becomes AETHER_WORKER_EGRESS_ALLOW
    # allowAll: true                          # anything except link-local and metadata
```

The chart passes the same list to the worker as `AETHER_WORKER_EGRESS_ALLOW`, so both layers
agree. NetworkPolicy needs a CNI that enforces it (Calico, Cilium, kube-router in k3s, ...).

With Compose, set `AETHER_WORKER_EGRESS_ALLOW` in the environment; Compose has no egress
firewall of its own, so use host firewall rules for the network layer.

## Tested

* `pkg/provider/netguard/netguard_test.go`: policy precedence, IPv4-mapped addresses, host
  extraction, dial-time refusal after name resolution, and the permanent `egress_denied` code.
* `internal/api/egress_e2e_test.go#TestWorkerEgress`: a discovery job against a destination
  outside the allowlist fails once, permanently, without a credential being issued; the same
  connection works once allowed; the PostgreSQL provider refuses at dial time on its own.
* `deploy/helm/chart_test.go#TestChartRenders`: default-deny worker egress, listed networks in
  both the policy and the environment, and `allowAll` still excluding metadata.

Not tested here: enforcement by a real CNI (the k3s test cluster is not run with the chart
images in CI).
