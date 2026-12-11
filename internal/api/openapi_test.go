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

// TestOpenAPIOperationIDs keeps every operation named, uniquely, so the generated SDKs
// (tools/sdkgen) have a stable method for each one.
func TestOpenAPIOperationIDs(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	valid := regexp.MustCompile(`^[a-z][A-Za-z0-9]*$`)
	for p, ops := range spec.Paths {
		for m, node := range ops {
			if m == "parameters" {
				continue
			}
			where := strings.ToUpper(m) + " " + p
			var op struct {
				OperationID string `yaml:"operationId"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			if !valid.MatchString(op.OperationID) {
				t.Errorf("%s: operationId %q missing or not lowerCamelCase", where, op.OperationID)
				continue
			}
			if prev, dup := seen[op.OperationID]; dup {
				t.Errorf("operationId %q used by %s and %s", op.OperationID, prev, where)
			}
			seen[op.OperationID] = where
		}
	}
}
