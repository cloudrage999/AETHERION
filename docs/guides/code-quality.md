# Code quality: scans, findings and the quality gate

AETHERION does not run your analyzers. Your CI runs them and uploads the reports. AETHERION
then does four things:

- normalizes the findings into one list;
- tells you which findings are new;
- applies the suppressions you approved;
- decides with the quality gate whether a release may deploy.

Each upload is stored as signed evidence (`quality_scan`) so you can show later what was
scanned and what it found.

## Supported reports

| Format (`--format`) | Tools | Category (default) |
|---|---|---|
| `sarif` (default) | Semgrep, CodeQL, Cppcheck, Clang Static Analyzer, Gitleaks, Trivy, Grype, OSV-Scanner, Checkov, tfsec, KICS, any SARIF 2.1 tool | detected from the tool: `sast`, `secrets`, `container`, `sca`, `iac` |
| `sonarqube` | SonarQube / SonarCloud `api/issues/search` JSON (closed issues are skipped) | `quality` |
| `clang-tidy` | `clang-tidy` text output (`bugprone-*`, `cert-*` and `clang-analyzer-*` checks are rated high) | `sast` |
| `sanitizer` | AddressSanitizer, LeakSanitizer, ThreadSanitizer, UndefinedBehaviorSanitizer test output | `runtime` |
| `valgrind` | Valgrind memcheck `--xml=yes` | `runtime` |
| `format-list` | files listed by `gofmt -l`, `prettier --list-different`, `black --check`, `ruff format --check`, `rustfmt --check`, `clang-format --dry-run` | `format` |
| `fuzz` (or `go-fuzz`, `libfuzzer`) | console output of Go native fuzzing (`go test -fuzz`) or a libFuzzer binary (`-fsanitize=fuzzer`, with ASan/UBSan) | `fuzzing` |

Coverage reports (`aeth quality coverage`) can be Cobertura XML (coverage.py, gcovr, JaCoCo
converted), LCOV (`lcov`, `c8`, `cargo llvm-cov`) or a Go cover profile.

Syft SBOMs (CycloneDX or SPDX JSON) go to the supply chain module instead, attached to the
artifact: see [supply-chain.md](supply-chain.md).

## Uploading from CI

```sh
semgrep scan --sarif -o semgrep.sarif
aeth quality upload semgrep.sarif
gitleaks detect --report-format sarif --report-path leaks.sarif
aeth quality upload leaks.sarif --category secrets
go test -coverprofile=cover.out ./... && aeth quality coverage cover.out
aeth quality check          # exits 3 when the gate fails
```

On GitHub Actions and GitLab CI, the repository and commit come from the CI environment. You
can also pass `--repo URL --commit SHA`, or `--run RUN_ID` to attach the scan to a pipeline run.

## Findings, fingerprints and "new"

Each finding gets a fingerprint built from the tool, rule, file and a normalized message. The
line number is not part of it, so a finding keeps its fingerprint when code above it moves. A
finding is **new** when the previous scan by the same tool of the same repository did not have
its fingerprint.

The current state of a commit is the latest scan of every tool for that commit. A later clean
run of a tool, such as a sanitizer run with no reports, replaces its earlier failing run.

Secret values are never stored: Gitleaks and similar tools report a location and a rule.

## Suppressions

```sh
aeth quality suppress https://github.com/acme/shop --rule python.eval --path app/templates/ \
  --reason "templated eval runs in the sandbox" --days 90
aeth quality suppress https://github.com/acme/shop --fingerprint 3f9c... \
  --reason "key revoked in IAM on 2026-12-01" --days 14
```

The rules for a suppression:

- It needs the `quality:manage` permission (approvers, admins).
- It needs a reason of at least 10 characters.
- It expires within a year; the default is 90 days.
- It is audited.
- Secrets can only be suppressed one fingerprint at a time, for at most 30 days, so the
  credential is confirmed as rotated rather than ignored forever.

Revoke a suppression with `aeth quality revoke ID`. Findings a tool already marked as
suppressed in its own output show as `tool_suppressed` and do not block.

## The quality gate

```json
{
  "block_severity": "high",
  "block_categories": ["sast", "secrets", "sca", "container", "iac", "runtime"],
  "block_secrets": true,
  "max_new_findings": 0,
  "min_coverage": 70,
  "required_categories": ["sast", "secrets"]
}
```

`aeth quality gate set gate.json` sets the gate. Setting it needs `quality:manage`. The gate
evaluates these checks for a commit:

| Check | Fails when |
|---|---|
| `required_scans` | no scan exists for a required category |
| `severity` | an open finding in a blocking category is at or above `block_severity` |
| `secrets` | any unsuppressed secret finding exists (when `block_secrets`) |
| `new_findings` | there are more new open findings than `max_new_findings` (`-1` turns it off) |
| `coverage` | the newest coverage report is below `min_coverage`, or there is none |

Once a gate is configured, every deployment checks it through the `quality` gate for the
commit of the release's build run (see [delivery.md](delivery.md)). Without a gate, the
deployment shows the quality check as `skipped`.

## Limits

- `perf` profiles, fuzzing results and load-test results are not parsed yet.
- Complexity and duplication metrics are not computed. Coverage is the only metric
  tracked over time.

## Fuzzing (CAP-CQS-015)

AETHERION does not run fuzzers itself; CI runs them and uploads what they print:

```sh
go test -fuzz=FuzzHeader -fuzztime=5m ./parser > fuzz.txt 2>&1; aeth quality upload fuzz.txt --format fuzz
./header_fuzz -max_total_time=300 > fuzz.txt 2>&1;            aeth quality upload fuzz.txt --format fuzz
```

Each crash becomes one finding in the `fuzzing` category, located at the first stack frame in
your own code (runtime, testing, sanitizer and libFuzzer frames are skipped). Go panics and
sanitizer memory errors are `high` (use-after-free and double-free are `critical`); failed
assertions, hangs, timeouts, leaks and out-of-memory are `medium`. Properties keep the fuzz
target, the reproducer file the fuzzer wrote (`testdata/fuzz/FuzzX/…` or `crash-…`), executions
and run time. Fingerprints ignore the numbers in the message, so the same bug found from another
input keeps its identity and its suppressions.

**The crashing input is never stored:** libFuzzer prints it as hex, as an escaped string and as
Base64; those lines are replaced before the report is kept as evidence. Keep the reproducer file
in CI artifacts or commit it to the corpus once the bug is fixed.

A run without a crash is a clean scan with no findings. Gate on it with
`"required_categories": ["fuzzing"]` and `"block_categories": [..., "fuzzing"]`.

Tested by `internal/quality/fuzz_test.go#TestLiveFuzzers` (real Go fuzzing and a real
clang 18 libFuzzer + AddressSanitizer binary) and `internal/api/fuzz_e2e_test.go#TestFuzzing`
(upload, gate failure, fixed code, clean run, gate pass). Corpus management, coverage reports
of fuzzing and OSS-Fuzz/ClusterFuzz integration are not provided; AFL++, Jazzer and Atheris
output is not parsed (their SARIF exports, where available, can be uploaded as `sarif`).
