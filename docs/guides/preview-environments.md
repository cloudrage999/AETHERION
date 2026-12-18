# Preview environments for pull and merge requests

CAP-DEV-012 gives each pull or merge request its own environment.

1. Enable previews on a pipeline with
   `PUT /pipelines/{id}/preview-settings`, sending
   `{"blueprint_id", "inputs", "bindings", "ttl_hours"}`. This needs `environment:write`
   and `delivery:write`. The blueprint must be **published (signed)** and must allow the
   `preview` environment type. The person who saves the settings owns the previews it creates.
2. Point the repository's webhook at the pipeline's hook URL. It is checked the same way as
   pipeline events (GitHub HMAC SHA-256 or GitLab token).
   - GitHub `pull_request`: `opened`, `reopened` and `ready_for_review` open a preview;
     `synchronize` updates it; `closed` (merged or not) closes it.
   - GitLab `Merge Request Hook`: `open` and `reopen` open a preview; `update` updates it;
     `close` and `merge` close it.
3. On **open or update**, a fresh environment of type `preview` is installed for the head
   commit, named `pr<number>-<sha7>-<pipeline>`. It is owned by the request author, and the
   previous preview of that request is superseded and torn down. A redelivered event for the
   same commit changes nothing.
4. On **close or merge**, the active preview is torn down, with teardown verification as usual.
5. Every preview also has the TTL, so the normal reconciler removes it even if a close event
   is lost.

`GET /pipelines/{id}/previews?number=42` shows each preview's history: active, superseded,
closed or failed, with its environment and status. Every event is audited as `preview.*`.

Tested in `internal/api/preview_e2e_test.go`. The previews create and drop real PostgreSQL
schemas through the signed `analytics-sandbox` blueprint, and the test covers both GitHub and
GitLab events.
