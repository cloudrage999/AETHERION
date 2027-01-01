package assess

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/internal/catalog"
)

const suite = `package x
func setup(t *testing.T) *h { url := dbtest.Fresh(t, "x"); _ = url; srv := httptest.NewServer(api); return &h{srv} }
func (h *h) connect() { h.post("simulated") }
func liveKafka(t *testing.T) string { return os.Getenv("AETHER_TEST_KAFKA") }
func TestPlatform(t *testing.T) { h := setup(t); h.get() }
func TestSimulated(t *testing.T) { h := setup(t); h.connect() }
func TestFakeServer(t *testing.T) { s := httptest.NewServer(mux); _ = s }
func TestKafka(t *testing.T) { _ = liveKafka(t) }
func TestStandIn(t *testing.T) { _ = os.Getenv("AETHER_TEST_LOCALSTACK") }
func TestTarget(t *testing.T) { setup(t); _ = os.Getenv("AETHER_TEST_TARGET_HOST") }
func TestLogic(t *testing.T) { add(1, 2) }
`

func files(extra map[string]string) Reader {
	m := map[string]string{"p/x_test.go": suite, "p/one_test.go": "package x\nfunc TestOnly(t *testing.T) { setup(t) }\n"}
	for k, v := range extra {
		m[k] = v
	}
	return Reader{
		Files: func(dir string) ([]string, error) {
			var out []string
			for k := range m {
				if rest, ok := strings.CutPrefix(k, dir+"/"); ok {
					out = append(out, rest)
				}
			}
			return out, nil
		},
		Read: func(p string) ([]byte, error) {
			if s, ok := m[p]; ok {
				return []byte(s), nil
			}
			return nil, fmt.Errorf("%s: no such file", p)
		},
	}
}

func TestLevels(t *testing.T) {
	for _, c := range []struct {
		title, mode string
		evidence    []string
		level, sys  string
	}{
		{"a", "native", []string{"p/x_test.go#TestPlatform"}, "platform", ""},
		{"a", "native", []string{"p/x_test.go#TestSimulated"}, "simulated", ""},
		{"a", "native", []string{"p/x_test.go#TestFakeServer"}, "simulated", ""},
		{"a", "native", []string{"p/x_test.go#TestStandIn"}, "simulated", ""},
		{"a", "connected", []string{"p/x_test.go#TestLogic", "p/x_test.go#TestKafka"}, "real", "Kafka"},
		{"a", "native", []string{"p/x_test.go#TestLogic"}, "unit", ""},
		{"a", "native", []string{"p/x_test.go#TestGone"}, "none", ""},
		{"a", "native", []string{"p/x.go", "docs/x.md"}, "none", ""},
		// a whole file counts only for what every test in it reaches
		{"a", "native", []string{"p/x_test.go"}, "unit", ""},
		{"a", "native", []string{"p/one_test.go"}, "platform", ""},
		// the PostgreSQL that a test changes is not evidence for another product
		{"pytest", "connected", []string{"p/x_test.go#TestTarget"}, "simulated", ""},
		{"PostgreSQL backups", "connected", []string{"p/x_test.go#TestTarget"}, "real", "PostgreSQL"},
		{"a", "native", []string{"web/e2e/a.spec.ts"}, "platform", ""},
		{"a", "native", []string{"web/src/a.test.ts"}, "unit", ""},
	} {
		cat := &catalog.Catalog{Domains: []catalog.Domain{{Capabilities: []catalog.Capability{{ID: "X", Title: c.title, Mode: c.mode, Status: "prototype", Evidence: c.evidence}}}}}
		got, err := Catalog(cat, files(map[string]string{"web/e2e/a.spec.ts": "test('x')"}))
		if err != nil {
			t.Fatal(err)
		}
		if v := got["X"]; v.Level != c.level || strings.Join(v.Systems, ",") != c.sys {
			t.Errorf("%v (%s, %s): got %+v, want %s %s", c.evidence, c.title, c.mode, v, c.level, c.sys)
		}
	}
}

// Every variable that the repository's tests use to find a system must be classified, so a new
// live test cannot be counted as a unit test, nor a tuning variable as a real system.
func TestEveryTargetVariableIsClassified(t *testing.T) {
	for _, v := range variables(t, "../../..") {
		if systems[v] == "" && !standIns[v] && !neutral[v] {
			t.Errorf("AETHER_TEST_%s is not classified in assess.go: a real system, a stand-in or neutral", v)
		}
	}
}
