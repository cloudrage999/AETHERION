package api_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/storage/memory"
)

// TestWorkImport migrates a real Gitea 1.22 repository's milestones, labelled issues with
// comments and wiki pages into work items and knowledge-center documents: a dry run that
// writes nothing, an import, a re-run that duplicates nothing, and a second run that picks up
// what changed on the forge (CAP-MIG-031).
func TestWorkImport(t *testing.T) {
	a, ta := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	if a == "" {
		t.Skip("Gitea not configured (scripts/test-targets.sh git)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	me := m(e.do("GET", "/api/v1/me", tok, nil, 200)["user"])["id"].(string)
	repo := "work" + fmt.Sprint(time.Now().UnixNano()%1e8)
	full := "aeth/" + repo

	// The source project: a milestone, labels, three issues (one closed, one with comments) and two wiki pages.
	giteaAPI(t, a, ta, "POST", "/user/repos", map[string]any{"name": repo, "auto_init": true, "private": true}, 201)
	giteaAPI(t, a, ta, "POST", "/repos/"+full+"/milestones", map[string]any{"title": "Beta", "description": "first users", "due_on": "2027-03-01T00:00:00Z"}, 201)
	bug := giteaAPI(t, a, ta, "POST", "/repos/"+full+"/labels", map[string]any{"name": "bug", "color": "#ee0701"}, 201)["id"]
	hi := giteaAPI(t, a, ta, "POST", "/repos/"+full+"/labels", map[string]any{"name": "priority/high", "color": "#eeee00"}, 201)["id"]
	feat := giteaAPI(t, a, ta, "POST", "/repos/"+full+"/labels", map[string]any{"name": "enhancement", "color": "#00ee00"}, 201)["id"]
	ms := giteaAPI(t, a, ta, "GET", "/repos/"+full+"/milestones/Beta", nil, 200)["id"]
	i1 := giteaAPI(t, a, ta, "POST", "/repos/"+full+"/issues", map[string]any{"title": "Checkout fails on empty cart", "body": "Steps:\n1. open cart",
		"labels": []any{bug, hi}, "milestone": ms, "assignees": []string{"aeth"}}, 201)["number"]
	giteaAPI(t, a, ta, "POST", "/repos/"+full+"/issues", map[string]any{"title": "Saved addresses", "body": "As a buyer...", "labels": []any{feat}}, 201)
	i3 := giteaAPI(t, a, ta, "POST", "/repos/"+full+"/issues", map[string]any{"title": "Old cleanup", "body": "done already"}, 201)["number"]
	giteaAPI(t, a, ta, "PATCH", fmt.Sprintf("/repos/%s/issues/%v", full, i3), map[string]any{"state": "closed"}, 201)
	giteaAPI(t, a, ta, "POST", fmt.Sprintf("/repos/%s/issues/%v/comments", full, i1), map[string]any{"body": "Reproduced on staging, mail @admin@acme.test"}, 201)
	giteaAPI(t, a, ta, "POST", fmt.Sprintf("/repos/%s/issues/%v/comments", full, i1), map[string]any{"body": "Root cause: nil cart total"}, 201)
	// Gitea 1.22 writes wiki pages to the wiki's "main" branch but its API reads "master" (the
	// write itself answers 404 after committing). syncWiki points master at main, the way an
	// administrator works around it, so the API can serve the pages.
	wikiCall := func(method, path string, body map[string]any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, a+"/api/v1/repos/"+full+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "token "+ta)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode != 404 {
			t.Fatalf("%s wiki %s: %d", method, path, resp.StatusCode)
		}
	}
	syncWiki := func() {
		auth := &githttp.BasicAuth{Username: "aeth", Password: ta}
		r, err := gogit.Clone(memory.NewStorage(), nil, &gogit.CloneOptions{URL: a + "/" + full + ".wiki.git", Auth: auth, ReferenceName: "refs/heads/main"})
		if err != nil {
			t.Fatal(err)
		}
		err = r.Push(&gogit.PushOptions{RemoteName: "origin", Auth: auth, Force: true, RefSpecs: []config.RefSpec{"refs/heads/main:refs/heads/master"}})
		if err != nil && err != gogit.NoErrAlreadyUpToDate {
			t.Fatal(err)
		}
	}
	page := func(title, body string) map[string]any {
		return map[string]any{"title": title, "content_base64": base64.StdEncoding.EncodeToString([]byte(body))}
	}
	wikiCall("POST", "/wiki/new", page("Home", "# Shop\nWelcome."))
	wikiCall("POST", "/wiki/new", page("Release Process", "1. tag\n2. deploy"))

	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "forge-" + repo, "value": ta}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "forge-" + repo, "provider": "git", "secret_ref": ref,
		"config": map[string]any{"url": a, "user": "aeth", "allow_http": true}}, 201)["connection"])["id"].(string)
	body := map[string]any{"connection_id": conn, "repository": full, "options": map[string]any{"user_map": map[string]any{"aeth": me}}}
	e.do("POST", o+"/work/imports", tok, merge(body, map[string]any{"repository": "aeth/../x"}), 400)
	e.do("POST", o+"/work/imports", tok, merge(body, map[string]any{"options": map[string]any{"type_labels": map[string]any{"bug": "defect"}}}), 400)

	run := func(dry bool) map[string]any {
		x := m(e.do("POST", o+"/work/imports", tok, merge(body, map[string]any{"dry_run": dry}), 202)["import"])
		var cur map[string]any
		e.drive(func() bool {
			cur = m(e.do("GET", o+"/work/imports/"+x["id"].(string), tok, nil, 200)["import"])
			return cur["status"] != "pending"
		})
		if cur["status"] != "done" {
			t.Fatalf("import: %v", cur)
		}
		return m(cur["report"])
	}
	counts := func(r map[string]any, k string) [3]float64 {
		c := m(r[k])
		return [3]float64{c["created"].(float64), c["updated"].(float64), c["unchanged"].(float64)}
	}
	items := func() []any {
		var out []any
		for _, it := range e.do("GET", o+"/work/items", tok, nil, 200)["items"].([]any) {
			if k, _ := m(it)["ext_key"].(string); len(k) > len(full) && k[:len(full)] == full {
				out = append(out, it)
			}
		}
		return out
	}

	// While the forge cannot serve its wiki, the report says so instead of importing nothing silently.
	r := run(true)
	if counts(r, "pages") != [3]float64{0, 0, 0} || len(r["warnings"].([]any)) != 1 {
		t.Fatalf("unreadable wiki: %v", r)
	}
	syncWiki()

	// Dry run: the full plan, nothing written.
	r = run(true)
	if counts(r, "items") != [3]float64{3, 0, 0} || counts(r, "comments") != [3]float64{2, 0, 0} || counts(r, "pages") != [3]float64{2, 0, 0} ||
		counts(r, "milestones") != [3]float64{1, 0, 0} || len(r["export_sha256"].(string)) != 64 {
		t.Fatalf("dry run: %v", r)
	}
	if n := len(items()); n != 0 {
		t.Fatalf("dry run wrote %d items", n)
	}

	r = run(false)
	if counts(r, "items") != [3]float64{3, 0, 0} || counts(r, "comments") != [3]float64{2, 0, 0} || counts(r, "pages") != [3]float64{2, 0, 0} {
		t.Fatalf("import: %v", r)
	}
	byTitle := map[string]map[string]any{}
	for _, it := range items() {
		byTitle[m(it)["title"].(string)] = m(it)
	}
	c := byTitle["Checkout fails on empty cart"]
	if c["type"] != "bug" || c["priority"] != "p1" || c["status"] != "todo" || c["assignee_id"] != me || c["milestone_id"] == nil ||
		!slices.Contains(toStrings(c["labels"]), "priority/high") || c["ext_url"] == nil {
		t.Fatalf("bug item: %v", c)
	}
	if s := byTitle["Saved addresses"]; s["type"] != "story" || s["priority"] != "p2" {
		t.Fatalf("story item: %v", s)
	}
	if s := byTitle["Old cleanup"]; s["status"] != "done" || s["type"] != "task" {
		t.Fatalf("closed item: %v", s)
	}
	cs := e.do("GET", o+"/work/items/"+c["key"].(string)+"/comments", tok, nil, 200)["items"].([]any)
	if len(cs) != 2 || m(cs[0])["author"] != "import:gitea/aeth" || len(m(cs[0])["mentions"].([]any)) != 0 {
		t.Fatalf("comments: %v", cs)
	}
	doc := m(e.do("GET", o+"/knowledge/"+repo+"-release-process", tok, nil, 200)["doc"])
	if doc["body"] != "1. tag\n2. deploy" || doc["status"] != "published" {
		t.Fatalf("wiki page: %v", doc)
	}
	mss := e.do("GET", o+"/work/milestones", tok, nil, 200)["items"].([]any)
	found := false
	for _, x := range mss {
		if m(x)["name"] == "Beta" && m(x)["due_date"] == "2027-03-01" {
			found = true
		}
	}
	if !found {
		t.Fatalf("milestone: %v", mss)
	}

	// Re-run: nothing duplicated.
	r = run(false)
	if counts(r, "items") != [3]float64{0, 0, 3} || counts(r, "comments") != [3]float64{0, 0, 2} || counts(r, "pages") != [3]float64{0, 0, 2} {
		t.Fatalf("re-run: %v", r)
	}

	// The forge moves on: an issue closes, a comment and a page change arrive.
	giteaAPI(t, a, ta, "PATCH", fmt.Sprintf("/repos/%s/issues/%v", full, i1), map[string]any{"state": "closed"}, 201)
	giteaAPI(t, a, ta, "POST", fmt.Sprintf("/repos/%s/issues/%v/comments", full, i1), map[string]any{"body": "Fixed in 1.4"}, 201)
	wikiCall("PATCH", "/wiki/page/Release-Process", page("Release Process", "1. tag\n2. deploy\n3. announce"))
	syncWiki()
	r = run(false)
	if counts(r, "items") != [3]float64{0, 1, 2} || counts(r, "comments") != [3]float64{1, 0, 2} || counts(r, "pages") != [3]float64{0, 1, 1} {
		t.Fatalf("delta run: %v", r)
	}
	if it := m(e.do("GET", o+"/work/items/"+c["key"].(string), tok, nil, 200)["item"]); it["status"] != "done" {
		t.Fatalf("closed upstream: %v", it)
	}
	if d := m(e.do("GET", o+"/knowledge/"+repo+"-release-process", tok, nil, 200)["doc"]); d["version"] != float64(2) {
		t.Fatalf("page version: %v", d)
	}
	if n := len(e.do("GET", o+"/work/imports", tok, nil, 200)["items"].([]any)); n != 5 {
		t.Fatalf("imports listed: %d", n)
	}
}
