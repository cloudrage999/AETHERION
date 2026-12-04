package api_test

// End-to-end test for the blueprint test harness: drafts are installed into an ephemeral
// environment through the change pipeline and torn down; the run passes only if both succeed.

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/blueprints/examples"
)

func TestBlueprintTestHarness(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
	src, _ := fs.ReadFile(examples.FS, "checkout-load-test.yaml")
	draft := e.do("POST", o+"/blueprints", tok, map[string]any{"source": string(src)}, 201)["id"].(string)

	run := func(bp string) map[string]any {
		t.Helper()
		tr := e.do("POST", o+"/blueprints/"+bp+"/tests", tok, map[string]any{"bindings": map[string]any{"platform": sim}}, 201)
		var last map[string]any
		e.drive(func() bool {
			for _, it := range e.do("GET", o+"/blueprints/"+bp+"/tests", tok, nil, 200)["items"].([]any) {
				if m := it.(map[string]any); m["id"] == tr["id"] {
					last = m
				}
			}
			return last["status"] != "running"
		})
		return last
	}

	// An unsigned draft can be tested (only by the harness) and passes when install and teardown succeed.
	ok := run(draft)
	if ok["status"] != "passed" || ok["applied"] != true || ok["torn_down"] != true || ok["stage"] != "done" {
		t.Fatalf("expected a passing test: %v", ok)
	}
	envID := ok["environment_id"].(string)
	env := e.do("GET", o+"/environments/"+envID, tok, nil, 200)
	if env["purpose"] != "blueprint_test" || env["status"] != "torn_down" || env["type"] != "test" || !strings.HasPrefix(env["name"].(string), "bpt-") {
		t.Fatalf("test environment: %v", env)
	}
	// Drafts still cannot be installed normally, and test environments cannot be promoted or upgraded.
	e.do("POST", o+"/environments", tok, map[string]any{"name": "x", "type": "test", "blueprint_id": draft, "bindings": map[string]any{"platform": sim}}, 400)
	e.do("POST", o+"/environments/"+envID+"/upgrade", tok, map[string]any{"dry_run": true}, 409)

	// A version whose change fails verification fails the test, and is still cleaned up.
	bad := strings.Replace(strings.Replace(string(src), "version: 1.0.0", "version: 1.0.1", 1),
		`params: {deployment: checkout, replicas: "${inputs.replicas}"}`, `params: {deployment: checkout, replicas: "${inputs.replicas}", fail_verification: true}`, 1)
	badID := e.do("POST", o+"/blueprints", tok, map[string]any{"source": bad}, 201)["id"].(string)
	failed := run(badID)
	if failed["status"] != "failed" || failed["applied"] != false || failed["torn_down"] != true || !strings.Contains(fmt.Sprint(failed["error"]), "checkout") {
		t.Fatalf("expected a failing test with cleanup: %v", failed)
	}

	// Production-only blueprints cannot be tested in ephemeral environments; retired ones not at all.
	prod := strings.Replace(strings.Replace(string(src), "version: 1.0.0", "version: 2.0.0", 1), "environment_types: [performance, staging, test]", "environment_types: [production]", 1)
	prodID := e.do("POST", o+"/blueprints", tok, map[string]any{"source": prod}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+prodID+"/tests", tok, map[string]any{"bindings": map[string]any{"platform": sim}}, 400)
	e.do("POST", o+"/blueprints/"+draft+"/publish", tok, nil, 200)
	e.do("POST", o+"/blueprints/"+draft+"/retire", tok, map[string]any{"reason": "superseded"}, 200)
	e.do("POST", o+"/blueprints/"+draft+"/tests", tok, map[string]any{"bindings": map[string]any{"platform": sim}}, 400)
	if a := e.do("GET", o+"/audit?action=blueprint.test_passed", tok, nil, 200); !strings.Contains(fmt.Sprint(a), "blueprint.test_passed") {
		t.Fatalf("test results must be audited: %v", a)
	}
}
