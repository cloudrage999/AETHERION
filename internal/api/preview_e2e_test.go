package api_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
)

// TestPreviewEnvironments drives preview environments from signed GitHub pull_request and GitLab
// merge request webhooks: a fresh environment (real PostgreSQL schemas from a signed blueprint)
// per head commit, superseded on update, kept on a duplicate event and torn down — verified gone —
// on merge or close (CAP-DEV-012).
func TestPreviewEnvironments(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	ctx := context.Background()

	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg-target", "value": pass}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"])["status"] == "connected"
	})
	src, _ := fs.ReadFile(examples.FS, "analytics-sandbox.yaml")
	draft := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)
	load, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	noPreview := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(load)}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+noPreview+"/publish", tok, nil, 200)

	e.do("POST", o+"/secrets", tok, map[string]any{"name": "gh-hook", "value": "hook-secret-value"}, 201)
	pid := m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "web-ci", "repo": "https://github.com/acme/web", "provider": "github_actions", "webhook_secret_ref": "local:gh-hook"}, 201)["pipeline"])["id"].(string)
	settings := map[string]any{"blueprint_id": draft, "inputs": map[string]any{"database": dbname, "team": "web"}, "bindings": map[string]any{"warehouse": conn}, "ttl_hours": 24}
	e.do("PUT", o+"/pipelines/"+pid+"/preview-settings", tok, settings, 400) // draft, unsigned
	settings["blueprint_id"] = noPreview
	e.do("PUT", o+"/pipelines/"+pid+"/preview-settings", tok, settings, 400) // no preview type
	e.do("POST", o+"/blueprints/"+draft+"/publish", tok, nil, 200)
	settings["blueprint_id"], settings["ttl_hours"] = draft, 500
	e.do("PUT", o+"/pipelines/"+pid+"/preview-settings", tok, settings, 400)
	settings["ttl_hours"] = 24
	e.do("PUT", o+"/pipelines/"+pid+"/preview-settings", tok, settings, 200)

	hook := func(action, sha string, merged bool, sig string, want int) map[string]any {
		t.Helper()
		body := []byte(fmt.Sprintf(`{"action":%q,"number":42,"pull_request":{"merged":%t,"html_url":"https://github.com/acme/web/pull/42","head":{"sha":%q,"ref":"feature/cart"},"user":{"login":"dev1"}}}`, action, merged, sha))
		if sig == "" {
			mac := hmac.New(sha256.New, []byte("hook-secret-value"))
			mac.Write(body)
			sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return e.raw("POST", "/api/v1/hooks/pipelines/"+pid+"/github", "", body, map[string]string{"X-Hub-Signature-256": sig, "X-GitHub-Event": "pull_request"}, want)
	}
	sha1, sha2 := strings.Repeat("ab12", 10), strings.Repeat("cd34", 10)
	hook("opened", sha1, false, "sha256=00", 401)
	hook("labeled", sha1, false, "", 204) // other actions are acknowledged and ignored
	out := hook("opened", sha1, false, "", 202)
	if out["action"] != "created" {
		t.Fatalf("open: %v", out)
	}
	first := out["preview_id"].(string)
	previews := func() map[string]map[string]any {
		r := map[string]map[string]any{}
		for _, p := range list(e.do("GET", o+"/pipelines/"+pid+"/previews?number=42", tok, nil, 200)["items"]) {
			r[m(p)["id"].(string)] = m(p)
		}
		return r
	}
	env1 := previews()[first]["environment_id"].(string)
	envStatus := func(id string) string { return e.do("GET", o+"/environments/"+id, tok, nil, 200)["status"].(string) }
	e.drive(func() bool { return envStatus(env1) == "ready" })
	got := e.do("GET", o+"/environments/"+env1, tok, nil, 200)
	if got["type"] != "preview" || got["owner"] != "dev1" || got["expires_at"] == nil || !strings.HasPrefix(got["name"].(string), "pr42-ab12ab1-") {
		t.Fatalf("preview environment: %v", got)
	}
	schemas := func() int {
		var n int
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		_ = c.QueryRow(ctx, `SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'sbx_web_%'`).Scan(&n)
		return n
	}
	if schemas() != 2 {
		t.Fatalf("preview schemas: %d", schemas())
	}
	// A redelivered event for the same commit changes nothing.
	if out := hook("synchronize", sha1, false, "", 202); out["action"] != "unchanged" || out["preview_id"] != first {
		t.Fatalf("duplicate: %v", out)
	}
	// A new commit gets a fresh preview; the old one is torn down.
	out = hook("synchronize", sha2, false, "", 202)
	if out["action"] != "created" || len(list(out["superseded"])) != 1 {
		t.Fatalf("update: %v", out)
	}
	second := out["preview_id"].(string)
	env2 := previews()[second]["environment_id"].(string)
	e.drive(func() bool { return envStatus(env1) == "torn_down" && envStatus(env2) == "ready" })
	if p := previews(); p[first]["status"] != "superseded" || p[second]["status"] != "active" || schemas() != 2 {
		t.Fatalf("after update: %v, %d schemas", p, schemas())
	}
	// Merging tears the preview down, verified.
	if out := hook("closed", sha2, true, "", 202); out["action"] != "torn_down" {
		t.Fatalf("close: %v", out)
	}
	e.drive(func() bool { return envStatus(env2) == "torn_down" })
	if p := previews(); p[second]["status"] != "closed" || p[second]["closed_at"] == nil || schemas() != 0 {
		t.Fatalf("after merge: %v, %d schemas", p, schemas())
	}
	if out := hook("closed", sha2, true, "", 202); out["action"] != "ignored" {
		t.Fatalf("second close: %v", out)
	}

	// GitLab merge requests use the same flow.
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "gl-hook", "value": "gitlab-token-value"}, 201)
	gl := m(e.do("POST", o+"/pipelines", tok, map[string]any{"name": "api-ci", "repo": "https://gitlab.example/acme/api", "provider": "gitlab_ci", "webhook_secret_ref": "local:gl-hook"}, 201)["pipeline"])["id"].(string)
	e.do("PUT", o+"/pipelines/"+gl+"/preview-settings", tok, settings, 200)
	mr := func(action string, token string, want int) map[string]any {
		body := []byte(fmt.Sprintf(`{"object_kind":"merge_request","user":{"username":"dev2"},"object_attributes":{"iid":7,"action":%q,"url":"https://gitlab.example/acme/api/-/merge_requests/7","source_branch":"fix","last_commit":{"id":%q}}}`, action, strings.Repeat("ef56", 10)))
		return e.raw("POST", "/api/v1/hooks/pipelines/"+gl+"/gitlab", "", body, map[string]string{"X-Gitlab-Token": token, "X-Gitlab-Event": "Merge Request Hook"}, want)
	}
	mr("open", "wrong", 401)
	if out := mr("open", "gitlab-token-value", 202); out["action"] != "created" {
		t.Fatalf("gitlab open: %v", out)
	}
	var gp map[string]any
	for _, p := range list(e.do("GET", o+"/pipelines/"+gl+"/previews", tok, nil, 200)["items"]) {
		gp = m(p)
	}
	e.drive(func() bool { return envStatus(gp["environment_id"].(string)) == "ready" })
	if out := mr("merge", "gitlab-token-value", 202); out["action"] != "torn_down" {
		t.Fatalf("gitlab merge: %v", out)
	}
	e.drive(func() bool { return envStatus(gp["environment_id"].(string)) == "torn_down" })

	// Disabled previews ignore events.
	settings["enabled"] = false
	e.do("PUT", o+"/pipelines/"+pid+"/preview-settings", tok, settings, 200)
	if out := hook("opened", sha1, false, "", 202); out["action"] != "ignored" {
		t.Fatalf("disabled: %v", out)
	}
	if lastAuditSeqAction(e, tok, "preview.created") == 0 || lastAuditSeqAction(e, tok, "preview.torn_down") == 0 {
		t.Fatal("preview events must be audited")
	}
}
