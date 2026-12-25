# MLflow model registry

The `mlflow` provider (part of CAP-INT-102) connects to an MLflow tracking server's REST API
(2.0). With `user` set it uses basic auth with the secret as password; with only a secret, the
secret is a bearer token; with neither, no authentication.

## Discovery

- `mlflow.experiment`: name, id, artifact location, tags and lifecycle.
- `mlflow.registered_model`: description, tags, aliases (alias to version), latest version.
- `mlflow.model_version`: source run, source URI, tags, status, deprecated stage and aliases.

## Operations

| Operation | Risk | What it does |
|---|---|---|
| `mlflow.create_model` | low | Registers a model with a description |
| `mlflow.set_version_tag` | low | Sets a tag on a version; the plan records the previous value |
| `mlflow.set_alias` | medium | Points an alias such as `champion` at a READY version. With `metric` and `min` and/or `max`, the version's source run must have that metric within the bounds, checked at plan and again at apply. The plan records the previous version |
| `mlflow.delete_alias` | medium, destructive | Removes an alias; versions are untouched |

Each change is verified by reading the registry back. Promoting with aliases through the change
pipeline gives model promotion its policy, approvals and evidence; serving systems that load
`models:/<name>@champion` pick up the new version.

## Limits

- Runs are read for gates, never changed; artifacts and traces are not read.
- Deprecated registry stages are discovered, not changed.
- Discovery reads 200 experiments, 200 models and 50 versions per model.
- KServe is not implemented: it needs a Kubernetes cluster that runs pods, which the test
  environment does not have.
- Tested against MLflow 3.19 with a SQLite backend and no authentication (`TestLiveMLflow`).

Start the test server with `bash scripts/test-targets.sh mlflow` (a virtualenv from PyPI on
127.0.0.1:5055).
