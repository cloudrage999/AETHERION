package api

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestOpenAPICoversRoutes fails when a public route is added to the server
// without being documented in api/openapi.yaml, or the spec documents a
// route the server does not serve.
func TestOpenAPICoversRoutes(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	specRaw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(specRaw, &spec); err != nil {
		t.Fatalf("openapi.yaml: %v", err)
	}
	documented := map[string]bool{}
	for p, ops := range spec.Paths {
		for m := range ops {
			if m == "parameters" {
				continue
			}
			documented[strings.ToUpper(m)+" "+p] = true
		}
	}

	re := regexp.MustCompile(`HandleFunc\("(GET|POST|PUT|PATCH|DELETE) ([^"]*)"(\+o(\+"([^"]*)")?)?`)
	served := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		method, path := m[1], m[2]
		if m[3] != "" { // "METHOD "+o+"/suffix" where o is the org prefix
			path = "/api/v1/orgs/{org}" + m[5]
		}
		if !strings.HasPrefix(path, "/api/v1/") {
			continue // health, metrics and worker routes are not public API
		}
		served[method+" "+strings.TrimPrefix(path, "/api/v1")] = true
	}
	if len(served) < 30 {
		t.Fatalf("route extraction looks broken: found %d routes", len(served))
	}
	var missing, extra []string
	for r := range served {
		if !documented[r] {
			missing = append(missing, r)
		}
	}
	for r := range documented {
		if !served[r] {
			extra = append(extra, r)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("routes missing from api/openapi.yaml:\n  %s", strings.Join(missing, "\n  "))
	}
	if len(extra) > 0 {
		t.Errorf("api/openapi.yaml documents routes the server does not serve:\n  %s", strings.Join(extra, "\n  "))
	}
}
