# Test suites

Nobody has to click through AETHERION to know whether it works. This is what runs, when, and what it
can and cannot show. Everything runs on GitHub Actions, which is free for a public repository.

| Workflow | When | What it does |
|---|---|---|
| `ci.yml` | every push | Static checks, Go tests with the race detector, attack tests against every API operation, provider tests against real targets (k3s, databases, brokers, SSH, ...), the console in Chromium, images and the Compose stack |
| `security.yml` | secrets and workflow checks on every push, the rest every Monday | Secrets in the history (gitleaks), abusable workflows (zizmor), code analysis (CodeQL; findings are in the Security tab), vulnerable packages in the images and unsafe deployment settings (Trivy), an attack from outside on the API and the console (OWASP ZAP) |
| `failover.yml` | every night | Three control planes and three workers, and faults on purpose |
| `browsers.yml` | every night | The console tests in Firefox and WebKit (Safari's engine) |
| `soak.yml` | every Sunday, 5 hours | Steady work, watched for leaks, stuck jobs and slowdown |

Each can be started by hand: **Actions**, the workflow, **Run workflow**. GitHub turns scheduled
workflows off after 60 days without activity in the repository; the same page turns them on again.

## Attack tests

`internal/api/attack_sweep_e2e_test.go` takes its list of operations from `api/openapi.yaml`, so a new
operation is attacked from the day it exists:

- without a session, with a forged token and with a worker's token;
- as a viewer, with a read-only token and as an outsider, wherever the permission is not theirs;
- as the owner of another organization, with the ids of real records in every path and body;
- with broken, oversized and hostile input, which must never cause an internal error or show
  database details.

`outage_e2e_test.go` takes the database away: every operation must answer 503, because a 401 would sign
everybody out and a 404 would say that their work is gone.

`scripts/zap-scan.sh <directory>` runs the ZAP attack on your own machine. It needs Docker and a
local PostgreSQL.

## Failover exercise

```sh
test/ha/run.py                         # every fault
test/ha/run.py leader-cut worker-kill  # some of them
```

It starts the installation of `test/ha/compose.yaml` and keeps requesting changes to a real PostgreSQL
while it cuts networks, kills and freezes processes, kills the database and restarts the control planes
one by one. Afterwards it compares what AETHERION reports with the statements the target really ran:

- a change is applied once, and reported as what happened;
- there is never more than one scheduler leader, and a new one within 45 seconds;
- every change ends, every event is delivered, and the audit chain is whole.

## Long run

`test/ha/soak.py 300` keeps the same installation busy for 300 minutes and compares the last quarter of
the run with the second one: memory, open files and goroutines of each process, database connections,
and how long answers take. It fails on growth, on any unexpected error, and on a job, change or event
that nobody finishes.

## Console

See [Console browser tests](console-tests.md).

## What this does not show

- Containers on one machine share its kernel, clock and disk. The failover exercise shows how
  AETHERION reacts to lost connections and processes, not how machines in several data centres behave.
- Providers of commercial clouds are tested against stand-ins such as LocalStack or recorded answers,
  not against paid accounts. `docs/TEST_DISCLOSURE.md` says for each test what is real.
- Five hours do not find what needs weeks.
- Scanners find known kinds of weakness. They do not replace a review by an outside expert.
- No test says whether people find the console easy to use.
