# Model training and MLOps pipelines

AETHERION runs model training as a governed pipeline (CAP-AIC-011, CAP-AIC-012, CAP-AIC-013):

1. **Train in the sandbox.** The worker exports one commit of a repository and runs your
   training command in the isolated build sandbox on a Docker build host: no network, no
   credentials, an unprivileged user, a read-only root filesystem, and CPU, memory, process and
   time limits. Params become environment variables (`AETH_PARAM_<NAME>`); names that look
   like credentials are refused.
2. **Report.** The command writes `$AETH_OUTPUT_DIR/metrics.json`
   (`{"metrics": {"r2": 0.97, "rmse": 0.4}}`) and its model files to `$AETH_OUTPUT_DIR/model/`.
3. **Record.** The worker, not the training code, records the run in MLflow: params, metrics,
   the commit (`mlflow.source.git.commit`), the image digest and the training run id as tags,
   and the model files through the tracking server's artifact proxy. Failed runs are recorded
   as `FAILED`.
4. **Gate and register.** With `register_model`, the files become a new model version only if
   the `gate` holds (for example `{"metric": "r2", "min": 0.99}`). The control plane checks the
   gate again from the reported metrics. A run that misses it ends `gate_failed`.
5. **Promote.** With `promote_alias`, a passing run opens an `mlflow.set_alias` change request
   for the new version. It is an ordinary change: approval policy applies, and the gate is
   checked again at plan and apply against the version's run in MLflow.

Every run keeps an evidence bundle with the log, commit, image digest, metrics, gate result
and model version.

## Queue

Runs wait in a per-organization queue: highest `priority` (0-9) first, then oldest.
`PUT /ml/training-settings {"max_concurrent": 2}` sets how many run at once (default 1). A
queued run shows its `queue_position` and can be cancelled; a running run ends at its
`timeout_s`.

## Example

```json
POST /api/v1/orgs/acme/ml/training-runs
{"name": "demand-weekly", "git_connection_id": "…", "repository": "ml/demand", "path": "model",
 "command": ["python3", "train.py"], "params": {"epochs": "20"},
 "builder_connection_id": "…", "image": "registry.internal/ml-train:3.12", "cpus": 4, "memory_mb": 8192,
 "tracker_connection_id": "…", "experiment": "demand", "register_model": "demand",
 "gate": {"metric": "r2", "min": 0.95}, "promote_alias": "champion", "priority": 5}
```

## Requirements

- A `git` connection, a `docker` connection to a build host and an `mlflow` connection.
- The MLflow server must proxy artifacts (`mlflow server --artifacts-destination …`, the
  default since MLflow 2); a run whose artifact store is not `mlflow-artifacts:` is refused.
- The training image carries the framework your code needs; the sandbox cannot install
  packages because it has no network.

## Limits

- CPU only. There is no GPU placement or GPU scheduling; the queue orders and limits runs per
  organization, not per accelerator.
- One container per run: no distributed training, checkpoints or resumable runs.
- Model output is limited to 256 MiB per run, metrics to 200 per run.
- Tested with a standard-library Python training script on MLflow 3.19 (SQLite, no auth).

Tests: `internal/api/mltraining_e2e_test.go#TestModelTrainingPipeline` (queue order, cancel,
concurrency, sandboxed training with no network or credentials, MLflow tags and artifacts,
gated registration, alias promotion through a change, gate failure, failed run) and
`providers/mlflow/training_test.go#TestLiveTrainingRecord`.
