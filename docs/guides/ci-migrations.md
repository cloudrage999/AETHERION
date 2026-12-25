# CI/CD pipeline migrations

A pipeline migration (CAP-MIG-027) moves a Jenkins freestyle job to Woodpecker CI.

```http
POST /api/v1/orgs/{org}/ci-migrations
{
  "name": "greet", "source_connection_id": "<jenkins>", "job": "greet",
  "git_connection_id": "<git provider connection to the forge>", "repository": "team/service", "branch": "main",
  "target_connection_id": "<woodpecker>", "environment": "production",
  "image": "alpine:3.20", "disable_source": true, "dry_run": false
}
GET /api/v1/orgs/{org}/ci-migrations/{id}
```

1. **Export.** A worker reads the job's `config.xml`. Shell build steps and string, text,
   boolean and choice parameters are carried. Everything else is listed under
   `report.not_migrated`: source checkout, triggers, wrappers, publishers, other build steps,
   agent labels, unsupported parameter types. Pipeline (Jenkinsfile) jobs are refused.
2. **Translate.** The control plane writes a Woodpecker workflow (default
   `.woodpecker.yaml`): one step per shell step in the chosen image, `set -e`, each parameter
   as `: "${NAME:=default}"` so a manual run's variables win over the Jenkins default, every
   `$` escaped from Woodpecker's own substitution, `skip_clone` when the job had no checkout,
   and a header that names the source job, its definition hash and what was not migrated.
   A dry run stops here with status `planned`.
3. **Changes.** Each step is an ordinary change request, so policy, approvals, verification
   and evidence apply: `git.commit_file` (fast-forward only, never a force push),
   `woodpecker.activate_repo`, `woodpecker.run_pipeline` (the migrated pipeline must succeed),
   and with `disable_source`, `jenkins.disable_job`. A step that does not succeed fails the
   migration and stops it. The evidence bundle holds the report and the step changes.

Limits: Jenkins to Woodpecker only. The workflow runs on the manual event; add push or cron
triggers in Woodpecker after cutover. Choice parameters become free variables. Credentials
bound in Jenkins are not migrated; recreate them as Woodpecker secrets.

`TestCIMigration` runs the whole flow against Jenkins LTS, Gitea 1.22 and Woodpecker 3.21
with a Docker agent: a dry run, then commit, activation, a successful migrated run, and the
Jenkins job disabled after a second person approved it.
