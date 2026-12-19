# Product and production readiness

`POST /api/v1/orgs/{org}/readiness-evaluations` evaluates whether a service (a product) is
ready (CAP-RPF-011, CAP-S2P-014). The verdict comes only from records the platform holds. A
check with nothing to read **fails**; nothing passes by default.

```json
{"service_id": "…", "profile": "production",
 "backup_policy_ids": ["…"], "dr_plan_id": "…"}
```

| Check | Reads | product | prelaunch | production |
|---|---|---|---|---|
| ownership | service owner and team | required | required | required |
| oncall | escalation policy on the service | warn | required | required |
| runbook | runbooks for the service | required | required | required |
| alerting | enabled alert rules linked to a runbook | warn | required | required |
| slo | SLOs for the service | warn | required | required |
| pipeline | connected CI pipelines | required | required | required |
| tests | test reports of the latest tested run: >0 tests, 0 failures or errors | required | required | required |
| release | latest approved release | required | required | required |
| supply_chain | every artifact of that release passes the supply-chain policy (signature, SBOM, vulnerabilities, licenses) | required | required | required |
| deployed | a succeeded deployment of that release to the last stage of the promotion path (default `production`) | warn | warn | required |
| backups | each linked policy, plus the promotion path's, is enabled and has a verified backup within 2× its interval | warn | required | required |
| dr_drill | the linked DR plan has a passed drill within its drill interval | warn | required | required |
| open_incidents | no open sev1/sev2 incidents | warn | required | required |
| postmortems | resolved sev1/sev2 incidents in the last 90 days have a published postmortem | warn | warn | warn |

`prelaunch` is production readiness before the first production deployment: the release does
not have to run in the last stage yet. The [product delivery](product-delivery.md) readiness gate
accepts it before production.

The verdict is `ready` when no required check fails. Each evaluation is stored with its
checks, inputs and an evidence bundle (`readiness_evaluation`), and is audited as
`readiness.evaluated`. `GET …/readiness-evaluations?service_id=` lists the history.

Tested in `internal/api/readiness_e2e_test.go`. The test builds a service from nothing:

- an unsigned release is refused by the supply-chain policy;
- product readiness passes, then production readiness passes after real deployments;
- a real PostgreSQL backup is verified, and an isolated-restore DR drill passes;
- an open sev2 incident blocks production readiness;
- a newer failing test run blocks both profiles.
