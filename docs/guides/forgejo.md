# Forgejo and Gitea (`forgejo`, CAP-INT-026)

The `forgejo` provider manages organizations, repositories and branch protection through the
REST API that Forgejo and Gitea share (`/api/v1`). It detects which one it is talking to, because
only Forgejo answers `/api/forgejo/v1/version`. Mirroring refs and migrating repositories between
forges is the [`git` provider](ci-migrations.md)'s job.

```json
{"provider": "forgejo", "config": {"url": "https://forge.example", "orgs": ["platform"]}, "secret_ref": "secret://forge-token"}
```

The secret is an access token with organization and repository scopes. `orgs` (optional) limits
discovery and changes to those organizations.

| Operation | What it does | Guards |
|---|---|---|
| `forgejo.create_org` | Creates an organization (private by default) | An existing organization with another visibility is a conflict; public is flagged |
| `forgejo.create_repo` | Creates a repository in an organization, private by default, with a first commit | The organization must exist; public is flagged |
| `forgejo.archive_repo` | Archives (read-only) or unarchives | Repositories are never deleted |
| `forgejo.set_branch_protection` | Creates or updates a rule: approvals, signed commits, stale approvals, rejected reviews, required status checks, direct pushes | The previous rule is recorded; pushes without review are flagged |
| `forgejo.remove_branch_protection` | Removes a rule | Unprotecting the default branch is flagged |

Discovery reports the server (version and flavor), organizations, and repositories with
visibility, archive and mirror state, default branch, size, protected branches, and whether the
default branch is protected.

## Testing

`TestLiveGitea` runs the whole cycle against a real Gitea 1.22. That is evidence for the shared
API, not for Forgejo itself. `TestLiveForgejo` runs the same cycle against
`codeberg.org/forgejo/forgejo:11` in CI (`scripts/test-targets.sh forgejo`). It has not been
observed passing yet, because AETHERION's development workspace cannot reach codeberg.org.
