# Helm releases

`providers/helm` (CAP-INT-021) manages Helm releases with the Helm SDK (3.22) against a
Kubernetes API server, using a service-account token like the Kubernetes provider.

- **One chart source.** Charts come only from the OCI registry path in the connection
  (`registry: registry.example/charts`), at an **exact** version; ranges are refused. An optional
  `digest` pins the chart's manifest digest, and apply refuses if the chart changed in the
  registry between plan and apply.
- **Exact plans.** `helm.upgrade` (install or upgrade) renders the chart with a server-side dry
  run and lists the release plus every resource that will be created, updated or deleted. Same
  chart version and values with no rendered difference is a noop. Hooks are counted and called
  out; their effects are not part of the plan.
- **Scope.** Releases may only live in the connection's `namespaces`; rendered resources in other
  namespaces, or cluster-scoped kinds (Namespace, ClusterRole, CRDs and so on), are refused unless
  `allow_cluster_scoped` is set.
- **Apply** waits for readiness and is atomic (a failed upgrade rolls back). `helm.rollback`
  plans the difference between the current and target revisions; `helm.uninstall` lists every
  resource it deletes and keeps release history.
- **Verification** reads the release back (deployed, chart version) and checks every rendered
  resource exists in the cluster; for rollback, that the current manifest equals the target's.
- **Discovery** lists releases with status, revision, chart and app version, and links them to
  the Deployments, StatefulSets, DaemonSets and Services they manage.

Registry access is anonymous; classic HTTP chart repositories are not used. Tested on k3s 1.31
with charts pushed to a `registry:2` instance (`providers/helm/helm_test.go#TestLiveHelm`).
