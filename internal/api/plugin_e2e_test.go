package api_test

// End-to-end test of out-of-process plugins over gRPC (CAP-PRV-005, CAP-SEC-015): the example
// kvfile provider plugin and secretsdir secret-store plugin are built, installed in the control
// plane and the worker, and used through the normal API: a connection whose secret comes from the
// secret-store plugin discovers a real PostgreSQL server, and kvfile changes are planned,
// policy-checked, applied and independently verified in the plugin process.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPlugins(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	bin := t.TempDir()
	for _, n := range []string{"kvfile", "secretsdir"} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(bin, n), "./examples/plugins/"+n)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %s", n, err, out)
		}
	}
	secrets, data := t.TempDir(), t.TempDir()
	_, _, pass, _ := targetDSN()
	if err := os.MkdirAll(filepath.Join(secrets, "pg"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "pg", "password"), []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AETHER_TEST_PROVIDER_PLUGINS", `[{"path":"`+filepath.Join(bin, "kvfile")+`"}]`)
	t.Setenv("AETHER_TEST_SECRET_PLUGINS", `[{"name":"files","path":"`+filepath.Join(bin, "secretsdir")+`","args":["-root","`+secrets+`"]}]`)
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }

	// The plugin provider is listed with its declared capabilities.
	found := false
	for _, p := range e.do("GET", "/api/v1/providers", tok, nil, 200)["items"].([]any) {
		if m(p)["name"] == "kvfile" {
			found = len(m(p)["operations"].([]any)) == 2
		}
	}
	if !found {
		t.Fatal("kvfile is not listed with its operations")
	}

	// A secret reference served by the secret-store plugin.
	host, user, _, dbname := targetDSN()
	pg := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "secret_ref": "plugin:files:pg/password",
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])
	e.do("POST", o+"/connections", tok, map[string]any{"name": "bad-ref", "provider": "postgresql", "secret_ref": "plugin:files:../etc/shadow",
		"config": map[string]any{"host": host, "user": user}}, 400)
	e.do("POST", o+"/connections/"+pg["id"].(string)+"/discover", tok, nil, 202)
	e.drive(func() bool {
		return e.do("GET", o+"/entities?limit=5&connection_id="+pg["id"].(string), tok, nil, 200)["total"].(float64) > 0
	})

	// Changes through the provider plugin: plan, policy, apply, independent verification.
	e.do("POST", o+"/connections", tok, map[string]any{"name": "kv-bad", "provider": "kvfile", "config": map[string]any{"dir": "relative"}}, 400)
	kv := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "kv", "provider": "kvfile", "config": map[string]any{"dir": data}}, 201)["connection"])["id"].(string)
	ch := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": kv, "operation": "kvfile.put", "params": map[string]any{"key": "feature.flag", "value": "on"}, "environment": "development"}, 201)
	c := e.waitTerminal(tok, "acme", ch["id"].(string))
	if c["status"] != "succeeded" {
		t.Fatalf("put: %s", toJSON(c))
	}
	if b, err := os.ReadFile(filepath.Join(data, "feature.flag")); err != nil || string(b) != "on" {
		t.Fatalf("file: %q %v", b, err)
	}
	ch = e.do("POST", o+"/changes", tok, map[string]any{"connection_id": kv, "operation": "kvfile.put", "params": map[string]any{"key": "Bad Key", "value": "x"}, "environment": "development"}, 201)
	if c = e.waitTerminal(tok, "acme", ch["id"].(string)); c["status"] != "failed" || !strings.Contains(toJSON(c), "invalid key") {
		t.Fatalf("bad key: %s", toJSON(c))
	}
	// Deleting is destructive: policy holds it for approval, exactly as for built-in providers.
	ch = e.do("POST", o+"/changes", tok, map[string]any{"connection_id": kv, "operation": "kvfile.delete", "params": map[string]any{"key": "feature.flag"}, "environment": "development"}, 201)
	if c = e.waitTerminal(tok, "acme", ch["id"].(string)); c["status"] != "awaiting_approval" {
		t.Fatalf("delete: %s", toJSON(c))
	}
	// The reference is never returned to clients (and the value never is).
	if strings.Contains(toJSON(e.do("GET", o+"/connections/"+pg["id"].(string), tok, nil, 200)), "plugin:files") {
		t.Fatal("the secret reference was returned")
	}
}
