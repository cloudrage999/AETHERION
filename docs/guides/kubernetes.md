# Installing on Kubernetes (Helm chart)

`deploy/helm/aetherion` installs the control plane (`aetherd`, one replica) and the execution-plane
workers (two by default). It does **not** make AETHERION highly available: the blob store is a
ReadWriteOnce volume, so the control plane runs as a single replica with the `Recreate` strategy.

```bash
kubectl create namespace aetherion
kubectl -n aetherion create secret generic aetherion \
  --from-literal=database-url='postgres://…' --from-literal=master-key="$(openssl rand -hex 32)" \
  --from-literal=worker-token="$(openssl rand -hex 24)" --from-literal=bootstrap-admin-password='…'
helm install aeth deploy/helm/aetherion -n aetherion --set existingSecret=aetherion
```

- **Security defaults.** Every pod runs as non-root (65532) with the RuntimeDefault seccomp
  profile, a read-only root filesystem, no capabilities and no service-account token. Secrets
  reach containers only through `secretKeyRef`.
- **Network.** A NetworkPolicy lets only the worker pods (and, if `networkPolicy.ingressNamespace`
  is set, the ingress controller's namespace) reach `aetherd`; the evaluation PostgreSQL accepts
  only `aetherd`.
- **Evaluation database.** `postgresql.enabled=true` with `postgresql.password` runs a single
  PostgreSQL pod. It is not backed up and not highly available; use your own database otherwise.
- **Ingress** is optional (`ingress.enabled`, `ingress.host`, `ingress.tls`).

Testing: `deploy/helm/chart_test.go#TestChartRenders` checks the rendering rules (required
secrets, security contexts, no secret values in environments, network policies, existing
secrets). `TestLiveChart` packages the chart, pushes it to an OCI registry and plans it with
AETHERION's own Helm provider, which is a server-side dry run against the cluster; with the images
loaded (`scripts/test-targets.sh chart-images`) it then installs it atomically, checks readiness and
sign-in through a port-forward, and waits for an in-cluster worker to discover a connection. The
install step runs in CI; it could not run in the development sandbox (its nested containers cannot
start pods), so the catalog keeps CAP-DPL-009 at `planned` until a CI run passes.
