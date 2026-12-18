package api_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/jackc/pgx/v5"
)

// TestRepositoryInit covers repository initialization (CAP-S2P-006) with automated testing set
// up from the first commit (CAP-S2P-011) against a real Gitea: preview, validation, a worker
// pushing the first commit to an empty repository, the pushed tree cloned back and its generated
// Go test actually run, CI that runs the tests and reports JUnit to AETHERION, and refusal to
// write to a repository that already has history.
func TestRepositoryInit(t *testing.T) {
	a, ta := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	if a == "" {
		t.Skip("Gitea not configured (scripts/test-targets.sh git)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "gitea", "value": ta}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "gitea", "provider": "git", "secret_ref": ref,
		"config": map[string]any{"url": a, "user": "aeth", "allow_http": true}}, 201)["connection"].(map[string]any)["id"].(string)
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
	name := fmt.Sprintf("svc%d", time.Now().UnixNano()%1e8)
	spec := map[string]any{"connection_id": conn, "repository": "aeth/" + name, "language": "go", "description": "Checkout API.",
		"security": true, "owners": []string{"@aeth"}, "image": "registry.example.test/aeth/" + name}

	// Preview and validation.
	p := e.do("POST", o+"/repository-inits/preview", tok, spec, 200)
	paths := fmt.Sprint(p["paths"])
	for _, want := range []string{"go.mod", "main_test.go", "Makefile", "Dockerfile", ".github/workflows/build.yml", "CODEOWNERS", "README.md", "scripts/push-image.sh"} {
		if !strings.Contains(paths, want) {
			t.Fatalf("preview lacks %s: %s", want, paths)
		}
	}
	ci := p["files"].(map[string]any)[".github/workflows/build.yml"].(string)
	if !strings.Contains(ci, "--junitfile report.xml") || !strings.Contains(ci, "aeth pipelines report-tests") || !strings.Contains(ci, "grype") {
		t.Fatalf("CI must run tests, report JUnit and scan: %s", ci)
	}
	for k, v := range map[string]any{"language": "cobol", "repository": "../etc", "owners": []string{"not an owner"}, "ci": "jenkins", "description": "a\nb"} {
		bad := map[string]any{}
		for kk, vv := range spec {
			bad[kk] = vv
		}
		bad[k] = v
		e.do("POST", o+"/repository-inits/preview", tok, bad, 400)
	}
	py := e.do("POST", o+"/repository-inits/preview", tok, map[string]any{"repository": "aeth/x", "language": "python"}, 200)
	if !strings.Contains(fmt.Sprint(py["paths"]), "tests/test_health.py") {
		t.Fatalf("python scaffold: %v", py["paths"])
	}
	bad := map[string]any{}
	for k, v := range spec {
		bad[k] = v
	}
	bad["connection_id"] = sim
	e.do("POST", o+"/repository-inits", tok, bad, 400)

	// The worker pushes the first commit.
	init := e.do("POST", o+"/repository-inits", tok, spec, 202)
	path := o + "/repository-inits/" + init["id"].(string)
	var got map[string]any
	e.drive(func() bool {
		got = e.do("GET", path, tok, nil, 200)
		return got["status"] != "pushing"
	})
	if got["status"] != "initialized" || len(fmt.Sprint(got["commit"])) != 40 {
		t.Fatalf("init: %v", got)
	}
	e.do("POST", o+"/repository-inits", tok, spec, 409)

	// Clone it back and run the generated tests.
	dir := t.TempDir()
	r, err := gogit.PlainClone(dir, false, &gogit.CloneOptions{URL: a + "/aeth/" + name + ".git", Auth: &githttp.BasicAuth{Username: "aeth", Password: ta}})
	if err != nil {
		t.Fatal(err)
	}
	head, _ := r.Head()
	if head.Hash().String() != got["commit"] || head.Name().String() != "refs/heads/main" {
		t.Fatalf("head %s %s, want %v", head.Name(), head.Hash(), got["commit"])
	}
	c, _ := r.CommitObject(head.Hash())
	if c.Author.Name != "AETHERION" || !strings.Contains(c.Message, "with tests and CI") {
		t.Fatalf("commit: %v", c)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "CODEOWNERS")); !strings.Contains(string(b), "* @aeth") {
		t.Fatalf("CODEOWNERS: %s", b)
	}
	cmd := exec.Command("go", "test", "-count=1", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "ok") {
		t.Fatalf("the generated tests must pass: %v\n%s", err, out)
	}

	// A repository with history is never written to.
	other := e.do("POST", o+"/repository-inits", tok, map[string]any{"connection_id": conn, "repository": "aeth/" + name + "-x", "language": "generic"}, 202)
	e.drive(func() bool {
		return e.do("GET", o+"/repository-inits/"+other["id"].(string), tok, nil, 200)["status"] == "initialized"
	})
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE repo_inits SET status='failed' WHERE id=$1`, other["id"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	again := e.do("POST", o+"/repository-inits", tok, map[string]any{"connection_id": conn, "repository": "aeth/" + name + "-x", "language": "generic"}, 202)
	var fail map[string]any
	e.drive(func() bool {
		fail = e.do("GET", o+"/repository-inits/"+again["id"].(string), tok, nil, 200)
		return fail["status"] != "pushing"
	})
	if fail["status"] != "failed" || !strings.Contains(fmt.Sprint(fail["error"]), "only writes to an empty repository") {
		t.Fatalf("existing history must be refused: %v", fail)
	}
	if len(e.do("GET", o+"/repository-inits", tok, nil, 200)["items"].([]any)) != 3 {
		t.Fatal("list")
	}
	if lastAuditSeqAction(e, tok, "repository.initialized") == 0 {
		t.Fatal("audit")
	}
}
