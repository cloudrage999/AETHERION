# Jenkins, Apache Pulsar and Graphviz export

## Jenkins (CAP-INT-027)

`providers/jenkins` talks to the Jenkins JSON API with a user and **API token** (the secret).

- **Discovery:** controller (queue length, busy and total executors), agents (offline, idle),
  jobs and folders two levels deep with their last five builds.
- **`jenkins.build`:** triggers a build of a buildable job. Parameters must be declared by the
  job (anything else is refused at plan time). Apply follows the queue item to the build, waits
  for the result (`wait_minutes`, default 30) and fails unless it is `SUCCESS`. Verification
  checks the job's latest completed build; concurrent builds of one job are not told apart.
- **`jenkins.disable_job` / `jenkins.enable_job`:** idempotent, verified by reading `buildable` back.

Job definitions, plugins and credentials are read-only. Tested against the Jenkins LTS image
(`providers/jenkins/jenkins_test.go#TestLiveJenkins`), including a failing build.

## Apache Pulsar (CAP-INT-058)

`providers/pulsar` uses the admin REST API (optional JWT as the secret).

- **Discovery:** clusters, tenants, namespaces with retention, persistent partitioned topics
  (partitions, producers, storage, rates) and subscriptions with backlog and consumers.
- **`pulsar.create_namespace`**, **`pulsar.create_topic`** (partitioned; a different partition
  count for an existing topic is refused), **`pulsar.set_retention`** (the plan shows the current
  policy and warns when it shrinks).
- **`pulsar.delete_topic`:** refused while any subscription has unacknowledged messages or
  producers or consumers are connected; the plan says which.

The `pulsar` system tenant is read-only. Tested against Pulsar 4.0 standalone
(`providers/pulsar/pulsar_test.go#TestLivePulsar`).

## Graphviz export of the resource graph (CAP-INT-085)

`GET /api/v1/orgs/{org}/graph?format=dot` returns the graph (the same filters as JSON: `type`,
`limit`, `as_of` for the time machine) as Graphviz DOT: one cluster per provider, simulated
entities dashed and labelled, inferred edges dashed with their confidence and method. Every label
is escaped, so names discovered from other systems cannot alter the document.

`format=svg` and `format=png` render on the control plane with Graphviz `dot`
(`AETHER_DOT_BIN`, 20-second deadline, 32 MiB cap). The distroless `aetherd` image does not include
Graphviz, so there those formats answer `501 renderer_unavailable`; download the DOT and run
`dot -Tsvg graph.dot > graph.svg` instead. Tests: `internal/inventory/dot_test.go`,
`internal/api/graph_export_e2e_test.go#TestGraphExport`.

## Woodpecker CI

The `woodpecker` provider (CAP-INT-029) connects with a Woodpecker personal API token
(`url`, `allow_http` for test servers only). Discovery lists the server, agents (admin
tokens only), active repositories with their latest pipeline status and the 20 most recent
pipelines of each. Operations:

- `woodpecker.activate_repo` activates a forge repository (Woodpecker adds a webhook on the forge); a noop when already active.
- `woodpecker.run_pipeline` starts a manual pipeline on a branch (default: the repository's default branch) with variables (identifiers, at most 50), waits up to `wait_minutes` and fails unless it succeeds. The repository's workflows must allow the `manual` event.

Pipeline definitions, secrets, registries and cron jobs stay in Woodpecker and the repository.
`TestLiveWoodpecker` runs against Woodpecker 3.21 with a Gitea 1.22 forge and a Docker agent:
activation, a succeeding and a failing pipeline (the step's own exit code), and discovery.
