package git

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// gitea calls the Gitea API of a test server.
func gitea(t *testing.T, base, token, method, path string, body any, want int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, base+"/api/v1"+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != want {
		t.Fatalf("%s %s: %d %v", method, path, resp.StatusCode, out)
	}
	return out
}

// GiteaSeed creates owner/name on a Gitea server with a commit on main, a release branch and a
// tag, and returns a function that adds a commit to main.
func giteaSeed(t *testing.T, base, token, name string) func(string) {
	gitea(t, base, token, "POST", "/user/repos", map[string]any{"name": name, "auto_init": true, "default_branch": "main", "private": true}, 201)
	gitea(t, base, token, "POST", "/repos/aeth/"+name+"/branches", map[string]any{"new_branch_name": "release-1", "old_branch_name": "main"}, 201)
	gitea(t, base, token, "POST", "/repos/aeth/"+name+"/tags", map[string]any{"tag_name": "v1.0.0", "target": "main", "message": "first release"}, 201)
	return func(content string) {
		gitea(t, base, token, "POST", "/repos/aeth/"+name+"/contents/notes-"+fmt.Sprint(time.Now().UnixNano())+".txt",
			map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(content)), "message": "add " + content, "branch": "main"}, 201)
	}
}

// TestLiveGit mirrors a private repository between two real Gitea 1.22 servers over smart
// HTTP, then copies only the ref that changed on a second pass (CAP-MIG-025).
func TestLiveGit(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	a := providertest.Env(t, "AETHER_TEST_GITEA_A", "scripts/test-targets.sh git")
	b := os.Getenv("AETHER_TEST_GITEA_B")
	ta, tb := os.Getenv("AETHER_TEST_GITEA_A_TOKEN"), os.Getenv("AETHER_TEST_GITEA_B_TOKEN")
	ctx := context.Background()
	name := fmt.Sprintf("svc%d", time.Now().UnixNano()%1000000)
	commit := giteaSeed(t, a, ta, name)
	repo := "aeth/" + name
	src := provider.Connection{Config: map[string]any{"url": a, "user": "aeth", "allow_http": true, "repositories": []any{repo}}, Secret: ta}
	dst := provider.Connection{Config: map[string]any{"url": b, "user": "aeth", "allow_http": true}, Secret: tb}
	if err := p.ValidateConfig(map[string]any{"url": a}); err == nil {
		t.Fatal("plain http needs allow_http")
	}
	if err := p.ValidateConfig(map[string]any{"url": a, "allow_http": true, "repositories": []any{"../etc"}}); err == nil {
		t.Fatal("invalid repository accepted")
	}
	if err := p.Health(ctx, src); err != nil {
		t.Fatal(err)
	}
	if _, err := Refs(ctx, provider.Connection{Config: src.Config, Secret: "wrong"}, repo, false); err == nil {
		t.Fatal("a wrong token must fail on a private repository")
	}
	obs, err := p.Discover(ctx, src)
	if err != nil || len(obs.Entities) != 2 || obs.Entities[1].ObservedState["branches"] != 2 || obs.Entities[1].ObservedState["tags"] != 1 {
		t.Fatalf("discover: %+v %v", obs, err)
	}

	work := t.TempDir()
	res, err := Mirror(ctx, src, dst, repo, "aeth/"+name+"-moved", work)
	if err != nil || len(res) != 3 {
		t.Fatalf("mirror: %+v %v", res, err)
	}
	for _, r := range res {
		if r.Status != "copied" {
			t.Fatalf("first pass: %+v", res)
		}
	}
	sa, _ := Refs(ctx, src, repo, false)
	sb, err := Refs(ctx, dst, "aeth/"+name+"-moved", false)
	if err != nil || fmt.Sprint(sa) != fmt.Sprint(sb) {
		t.Fatalf("refs differ: %v vs %v (%v)", sa, sb, err)
	}

	commit("second")
	res, err = Mirror(ctx, src, dst, repo, "aeth/"+name+"-moved", work)
	if err != nil {
		t.Fatal(err)
	}
	copied := 0
	for _, r := range res {
		if r.Status == "copied" {
			copied++
			if r.Ref != "refs/heads/main" {
				t.Fatalf("only main changed: %+v", res)
			}
		}
	}
	if copied != 1 {
		t.Fatalf("second pass: %+v", res)
	}
	if _, err := Mirror(ctx, src, dst, "aeth/does-not-exist", "aeth/x", work); err == nil {
		t.Fatal("a missing source must fail")
	}
	if ents, _ := os.ReadDir(work); len(ents) != 0 {
		t.Fatalf("work directory not cleaned: %v", ents)
	}
}

// TestLiveCommitFile writes a file through git.commit_file on a real Gitea.
func TestLiveCommitFile(t *testing.T) {
	p := New()
	a := providertest.Env(t, "AETHER_TEST_GITEA_A", "scripts/test-targets.sh git")
	ta := os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	name := fmt.Sprintf("cf%d", time.Now().UnixNano()%1000000)
	giteaSeed(t, a, ta, name)
	repo := "aeth/" + name
	conn := provider.Connection{Config: map[string]any{"url": a, "user": "aeth", "allow_http": true}, Secret: ta}
	providertest.Refused(t, p, conn, "git.commit_file", map[string]any{"repository": repo, "branch": "main", "path": "../x", "content": "x"})
	providertest.Refused(t, p, conn, "git.commit_file", map[string]any{"repository": repo, "branch": "main", "path": ".git/config", "content": "x"})
	providertest.Refused(t, p, conn, "git.commit_file", map[string]any{"repository": repo, "branch": "no-such-branch", "path": "a.txt", "content": "x"})
	params := map[string]any{"repository": repo, "branch": "main", "path": "ci/.woodpecker.yaml", "content": "steps: []\n", "message": "Add CI"}
	pl, _ := providertest.Cycle(t, p, conn, "git.commit_file", params, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("plan: %+v", pl)
	}
	params["content"] = "steps:\n  - name: x\n"
	if pl, _ := providertest.Cycle(t, p, conn, "git.commit_file", params, provider.Verified); pl.Changes[0].Action != "update" {
		t.Fatalf("update plan: %+v", pl)
	}
	got, _, err := ReadFile(context.Background(), conn, repo, "main", "README.md")
	if err != nil || got == nil {
		t.Fatalf("earlier files survive: %v", err)
	}
}
