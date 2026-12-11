package api_test

// End-to-end test of resource graph export in Graphviz formats (CAP-INT-085).

import (
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

func TestGraphExport(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sc := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)
	simID := sc["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+simID, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	get := func(format string) (int, string, string) {
		req, _ := http.NewRequest("GET", e.ts.URL+o+"/graph?format="+format, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("Content-Type"), string(b)
	}
	code, ctype, body := get("dot")
	if code != 200 || !strings.HasPrefix(ctype, "text/vnd.graphviz") || !strings.HasPrefix(body, "digraph aetherion {") ||
		!strings.Contains(body, "k8s.deployment") || !strings.Contains(body, " -> ") || !strings.Contains(body, `tooltip="SIMULATED"`) {
		t.Fatalf("dot: %d %s\n%.500s", code, ctype, body)
	}
	if code, _, _ := get("pdf"); code != 400 {
		t.Fatalf("pdf: %d", code)
	}
	code, ctype, body = get("svg")
	if _, err := exec.LookPath("dot"); err != nil {
		if code != 501 {
			t.Fatalf("without graphviz svg must be 501, got %d", code)
		}
		t.Log("SKIPPED svg rendering: graphviz not installed")
		return
	}
	if code != 200 || ctype != "image/svg+xml" || !strings.Contains(body, "<svg") {
		t.Fatalf("svg: %d %s", code, ctype)
	}
}
