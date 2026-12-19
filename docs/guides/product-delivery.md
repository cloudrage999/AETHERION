# Product delivery: staging to production

A service's promotion path (see [delivery](delivery.md)) can run on real environments. Bind a
stage to an environment and a deployment to that stage stops being a record that a CD system
reports on: AETHERION upgrades the environment itself and finishes the deployment when the
environment settles.

## Bind stages to environments

```
PUT /api/v1/orgs/{org}/ops/services/{id}/stage-targets/staging
{"environment_id": "…", "input": "tag", "value_template": "{version}"}
```

- `input` is a string input that the environment's blueprint declares. A deployment sets it to
  `value_template` with `{version}` replaced by the release version (for example
  `registry.example/shop:{version}` for an image input).
- The `production` stage must run in a `production` environment, a production environment can
  only run the last stage, and an environment runs one stage at most.
- `DELETE …/stage-targets/{stage}` unbinds the stage.

Binding needs `delivery:approve`, like the promotion path.

## What a deployment does on a bound stage

1. The usual gates run (approval, promotion order, supply chain, tests, quality, database
   migration and, on the last stage, readiness). A blocked deployment does not touch the
   environment.
2. The environment is upgraded to a new revision with the release value. This is the normal
   environment upgrade: every resource change goes through change policy, so production
   changes wait for approval, and destructive ones (removing the previous container, say) need
   a second admin and a known impact. Run discovery on the connection so that impact is known.
3. When the environment settles `ready`, the deployment succeeds with an evidence bundle. When
   it settles `failed`, the deployment fails and a rollback deployment upgrades the environment
   back to the release that ran before.

Only the `rolling` strategy is accepted on a bound stage, since the environment applies a
release in one rollout. Outcomes cannot be reported by hand on a bound stage.

## Production readiness before the last stage

```
PUT /api/v1/orgs/{org}/ops/services/{id}/promotion-path
{"stages": ["staging", "production"], "require_readiness": true, "readiness_max_age_hours": 72}
```

With `require_readiness`, deployments to the last stage need a `ready` verdict from a
[readiness](readiness.md) evaluation of the service, newer than `readiness_max_age_hours`.
Use the `prelaunch` profile before the first production deployment: it holds every production
criterion (on-call, alerting, SLOs, verified backups, a passed DR drill, no open incidents)
except that the release already runs in production.

## The delivery view

`GET /api/v1/orgs/{org}/ops/services/{id}/delivery` takes the newest approved release and shows,
for each stage, the environment that runs it, the version running there, an active deployment,
the gates for the release and a state: `current`, `in_progress`, `ready`, `waiting` (for the
previous stage), `blocked` or `no_release`. `next` names the next step, for example
`deploy 1.1.0 to production` or `fix the failing gates for production: readiness`.

## Tested

`internal/api/product_delivery_e2e_test.go#TestProductDelivery` runs the whole path on a real
Docker engine: staging and production environments from one signed blueprint, a staging
deployment that replaces the container, production blocked until a pre-launch readiness verdict
(with a real verified backup and DR drill), a production rollout whose changes wait for approval,
and a release whose image does not exist failing in staging and rolling the environment back.
