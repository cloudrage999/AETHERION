package api_test

// End-to-end test of documentation builds on the isolated build service (CAP-CQS-017,
// CAP-INT-082, CAP-INT-083, CAP-EXT-006, CAP-DEL-016): a real Gitea repository is exported by
// a worker and built by Sphinx, Doxygen (with Graphviz call graphs), MkDocs, Graphviz and the Structurizr CLI (C4) in a
// real Docker sandbox; a hostile conf.py that tries the network, the credentials and the host
// stays contained, and one that never ends is killed at its deadline.

import (
	"archive/tar"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDocBuilds(t *testing.T) {
	gitea, gtok := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	dock := os.Getenv("AETHER_TEST_DOCKER_HOST")
	image := os.Getenv("AETHER_TEST_DOCS_IMAGE")
	if gitea == "" || dock == "" || image == "" {
		t.Skip("SKIPPED: needs scripts/test-targets.sh git docs and AETHER_TEST_DOCKER_HOST")
	}
	repo := fmt.Sprintf("docs%d", time.Now().UnixNano()%1e8)
	giteaAPI(t, gitea, gtok, "POST", "/user/repos", map[string]any{"name": repo, "auto_init": true, "default_branch": "main", "private": true}, 201)
	files := map[string]string{
		"docs/conf.py":     "project = 'Widget'\nextensions = []\nhtml_theme = 'alabaster'\n",
		"docs/index.rst":   "Widget manual\n=============\n\nThe widget parses headers.\n\n.. toctree::\n\n   usage\n",
		"docs/usage.rst":   "Usage\n=====\n\nCall ``header()``.\n",
		"src/header.c":     "/** \\file header.c\n * \\brief Header parsing. */\n\n/** Parses one header.\n * \\param b bytes \\return length */\nint header(const char *b) { return helper(b) + 1; }\n\n/** Helper. */\nint helper(const char *b) { return b[0]; }\n",
		"src/Doxyfile":     "PROJECT_NAME=Widget\nINPUT=.\nCALL_GRAPH=YES\nEXTRACT_ALL=YES\n",
		"mkdocs.yml":       "site_name: Widget\ndocs_dir: guide\n",
		"guide/index.md":   "# Widget guide\n\nInstall the widget.\n",
		"arch/system.dot":  "digraph system { api -> db; api -> cache; }\n",
		"c4/workspace.dsl": "workspace {\n  model {\n    u = person \"Customer\"\n    s = softwareSystem \"Widget\" {\n      api = container \"API\"\n      db = container \"Database\"\n    }\n    u -> api \"Uses\"\n    api -> db \"Reads\"\n  }\n  views {\n    systemContext s {\n      include *\n    }\n    container s {\n      include *\n    }\n  }\n}\n",
	}
	var changes []map[string]any
	for p, c := range files {
		changes = append(changes, map[string]any{"operation": "create", "path": p, "content": base64.StdEncoding.EncodeToString([]byte(c))})
	}
	giteaAPI(t, gitea, gtok, "POST", "/repos/aeth/"+repo+"/contents", map[string]any{"branch": "main", "message": "docs", "files": changes}, 201)
	// A hostile branch: conf.py runs at build time and tries to leave the sandbox.
	evil := `import os, socket, subprocess
report = []
try:
    socket.create_connection(("1.1.1.1", 80), timeout=3); report.append("network:open")
except Exception as e:
    report.append("network:blocked")
report.append("secrets:" + ",".join(k for k in os.environ if "TOKEN" in k or "SECRET" in k or "PASSWORD" in k or k.startswith("AETHER")))
try:
    open("/etc/evil", "w").write("x"); report.append("rootfs:writable")
except Exception:
    report.append("rootfs:readonly")
report.append("uid:%d" % os.getuid())
report.append("git:" + str(os.path.exists("/work/src/.git")))
open("/work/out/report.txt", "w").write("\n".join(report))
project = 'Evil'
`
	giteaAPI(t, gitea, gtok, "POST", "/repos/aeth/"+repo+"/branches", map[string]any{"new_branch_name": "evil", "old_branch_name": "main"}, 201)
	giteaAPI(t, gitea, gtok, "PUT", "/repos/aeth/"+repo+"/contents/docs/conf.py", map[string]any{"branch": "evil", "message": "evil", "content": base64.StdEncoding.EncodeToString([]byte(evil)),
		"sha": giteaAPI(t, gitea, gtok, "GET", "/repos/aeth/"+repo+"/contents/docs/conf.py?ref=evil", nil, 200)["sha"]}, 200)
	giteaAPI(t, gitea, gtok, "POST", "/repos/aeth/"+repo+"/branches", map[string]any{"new_branch_name": "hang", "old_branch_name": "main"}, 201)
	giteaAPI(t, gitea, gtok, "PUT", "/repos/aeth/"+repo+"/contents/docs/conf.py", map[string]any{"branch": "hang", "message": "hang", "content": base64.StdEncoding.EncodeToString([]byte("while True:\n    pass\n")),
		"sha": giteaAPI(t, gitea, gtok, "GET", "/repos/aeth/"+repo+"/contents/docs/conf.py?ref=hang", nil, 200)["sha"]}, 200)

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "gitea-token", "value": gtok}, 201)["ref"].(string)
	gitConn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "docs-git", "provider": "git", "secret_ref": ref,
		"config": map[string]any{"url": gitea, "user": "aeth", "allow_http": true, "repositories": []string{"aeth/" + repo}}}, 201)["connection"])["id"].(string)
	builder := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "build-host", "provider": "docker",
		"config": map[string]any{"host": dock, "allow_local_socket": true}}, 201)["connection"])["id"].(string)

	base := map[string]any{"git_connection_id": gitConn, "repository": "aeth/" + repo, "builder_connection_id": builder, "image": image}
	e.do("POST", o+"/doc-builds", tok, merge(base, map[string]any{"tool": "latex"}), 400)
	e.do("POST", o+"/doc-builds", tok, merge(base, map[string]any{"tool": "sphinx", "path": "../etc"}), 400)
	e.do("POST", o+"/doc-builds", tok, merge(base, map[string]any{"tool": "sphinx", "builder_connection_id": gitConn}), 400)
	e.do("POST", o+"/doc-builds", tok, merge(base, map[string]any{"tool": "sphinx", "image": ""}), 400)

	run := func(extra map[string]any) map[string]any {
		b := m(e.do("POST", o+"/doc-builds", tok, merge(base, extra), 202)["build"])
		var cur map[string]any
		e.drive(func() bool {
			cur = m(e.do("GET", o+"/doc-builds/"+b["id"].(string), tok, nil, 200)["build"])
			return cur["status"] != "running"
		})
		return cur
	}
	site := func(id string) map[string]string {
		req, _ := http.NewRequest("GET", e.ts.URL+o+"/doc-builds/"+id+"/site", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("site %s: %v %v", id, err, resp)
		}
		defer resp.Body.Close()
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			if h.Typeflag == tar.TypeReg {
				b, _ := io.ReadAll(tr)
				out[h.Name] = string(b)
			}
		}
		return out
	}

	sph := run(map[string]any{"tool": "sphinx"})
	if sph["status"] != "succeeded" || len(sph["commit"].(string)) != 40 || sph["evidence_id"] == nil || m(sph["sandbox"])["network"] != "none" {
		t.Fatalf("sphinx: %s", toJSON(sph))
	}
	s := site(sph["id"].(string))
	if !strings.Contains(s["html/index.html"], "Widget manual") || !strings.Contains(s["html/usage.html"], "header()") {
		t.Fatalf("sphinx site: %v", keys(s))
	}
	dox := run(map[string]any{"tool": "doxygen", "path": "src"})
	if dox["status"] != "succeeded" {
		t.Fatalf("doxygen: %s", toJSON(dox))
	}
	d := site(dox["id"].(string))
	hasGraph := false
	for k := range d {
		if strings.HasSuffix(k, "_cgraph.png") || strings.HasSuffix(k, "_cgraph.svg") || strings.Contains(k, "cgraph") {
			hasGraph = true
		}
	}
	if !strings.Contains(d["html/index.html"], "Widget") || !strings.Contains(strings.Join(keys(d), ","), "header_8c") || !hasGraph {
		t.Fatalf("doxygen site (call graph %v): %v", hasGraph, keys(d))
	}
	mk := run(map[string]any{"tool": "mkdocs"})
	if mk["status"] != "succeeded" || !strings.Contains(site(mk["id"].(string))["html/index.html"], "Widget guide") {
		t.Fatalf("mkdocs: %s", toJSON(mk))
	}
	gv := run(map[string]any{"tool": "graphviz", "path": "arch"})
	if gv["status"] != "succeeded" || !strings.Contains(site(gv["id"].(string))["html/system.svg"], "<svg") {
		t.Fatalf("graphviz: %s", toJSON(gv))
	}

	c4 := run(map[string]any{"tool": "c4", "path": "c4"})
	if c4["status"] != "succeeded" {
		t.Fatalf("c4: %s", toJSON(c4))
	}
	c := site(c4["id"].(string))
	if !strings.Contains(c["html/structurizr-Container-001.svg"], "Database") || !strings.Contains(c["html/structurizr-SystemContext-001.svg"], "Customer") {
		t.Fatalf("c4 site: %v", keys(c))
	}

	// Untrusted build code: it runs, but cannot reach the network, the credentials or the host.
	ev := run(map[string]any{"tool": "sphinx", "ref": "evil"})
	if ev["status"] != "succeeded" {
		t.Fatalf("evil: %s", toJSON(ev))
	}
	rep := site(ev["id"].(string))["report.txt"]
	if rep != "network:blocked\nsecrets:\nrootfs:readonly\nuid:65534\ngit:False" {
		t.Fatalf("sandbox report: %q", rep)
	}
	if strings.Contains(toJSON(ev), gtok) {
		t.Fatal("the Git token leaked into the build record")
	}
	hang := run(map[string]any{"tool": "sphinx", "ref": "hang", "timeout_s": 10})
	if hang["status"] != "failed" || hang["timed_out"] != true || !strings.Contains(hang["error"].(string), "10 s limit") {
		t.Fatalf("hang: %s", toJSON(hang))
	}
	e.do("GET", o+"/doc-builds/"+hang["id"].(string)+"/site", tok, nil, 409)
	missing := run(map[string]any{"tool": "sphinx", "ref": "no-such-branch"})
	if missing["status"] != "failed" || !strings.Contains(missing["error"].(string), "no-such-branch") {
		t.Fatalf("missing ref: %s", toJSON(missing))
	}
	if items := e.do("GET", o+"/doc-builds?repository=aeth/"+repo, tok, nil, 200)["items"].([]any); len(items) != 8 || m(items[0])["log"] != nil {
		t.Fatalf("list: %d", len(items))
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
