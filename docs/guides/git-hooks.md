# Git hooks (CAP-DEV-020)

`aeth hooks` puts AETHERION's checks into a developer's own Git workflow, before anything leaves
the laptop. It needs no server and no login. Tested by `pkg/githooks/githooks_test.go#TestRealGitHooks`,
which builds the real `aeth` binary, installs the hooks into a real repository and drives them
with `git commit` and `git push` to a real remote.

```sh
aeth hooks install            # in the repository; --repo DIR for another one
aeth hooks status
aeth hooks uninstall
```

`install` writes three short shell shims (`pre-commit`, `commit-msg`, `pre-push`) into the
directory Git reads hooks from (`core.hooksPath` is respected). Each shim calls the `aeth` binary
that installed it by its absolute path. A hook someone else wrote is **kept**; with `--force` it
is moved to `HOOK.pre-aeth`, and `uninstall` puts it back exactly as it was.

## What the hooks check

| Hook | Checks |
|---|---|
| pre-commit | secrets on added lines of the staged diff; merge conflict markers; staged files larger than `aeth.hooks.maxFileSize` (default 5 MiB) |
| commit-msg | secrets in the message; Conventional Commits (`type(scope): summary`, known types, ≤ 100 characters) when enabled |
| pre-push | secrets and conflict markers in every commit the push adds (also commits made with `--no-verify`); direct pushes to protected branches |

Secrets found: private keys, AWS access keys, GitHub, GitLab, Slack, Google, Stripe and LLM API
tokens, AETHERION tokens, JWTs and URLs with an embedded password. **The value is never printed**,
only the file, line, commit and kind. A line that holds a deliberate fake (documentation, test
fixtures) is allowed with the marker `aeth:allow-secret` on the same line.

## Settings (git config, per repository or global)

```sh
git config aeth.hooks.conventionalCommits true
git config aeth.hooks.protectedBranches main,release
git config aeth.hooks.maxFileSize 10485760     # 0 turns the size check off
git config aeth.hooks.skipSecrets true         # repositories of test fixtures only
```

## Limits

Local hooks are a convenience, not a control: anyone can skip them with `git commit --no-verify`
or `git push --no-verify`, and they do not run on a machine where they are not installed. The
server-side controls (code quality secret findings and the quality gate, branch protection on the
Git host) are what enforce policy; the hooks catch mistakes earlier. The scan is pattern-based and
does not measure entropy, so unusual secret formats are not found.
