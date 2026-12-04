package blueprint

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/blueprints/examples"
	"github.com/aetherion/aetherion/internal/providers"
)

func mustParse(t *testing.T, src string) *Spec {
	t.Helper()
	s, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return s
}

func TestExamplesValidate(t *testing.T) {
	reg := providers.Default()
	files, _ := fs.Glob(examples.FS, "*.yaml")
	if len(files) < 2 {
		t.Fatalf("expected example blueprints, got %v", files)
	}
	for _, f := range files {
		src, _ := fs.ReadFile(examples.FS, f)
		s := mustParse(t, string(src))
		if err := Validate(s, reg); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

const base = `apiVersion: aetherion.io/v1
kind: Blueprint
metadata: {name: demo, version: 1.2.3}
inputs:
  - {name: db, type: string, required: true}
  - {name: n, type: int, default: 3}
bindings: [{name: pg, provider: postgresql}, {name: sim, provider: simulated}]
resources:
  - id: a
    binding: pg
    operation: postgres.create_schema
    params: {database: "${inputs.db}", schema: "s_${env.short_id}"}
  - id: b
    binding: sim
    operation: simulated.scale_deployment
    depends_on: [a]
    params: {deployment: checkout, replicas: "${inputs.n}"}
`

func problems(err error) string {
	var v *ValidationError
	if !errors.As(err, &v) {
		return ""
	}
	var b strings.Builder
	for _, p := range v.Problems {
		b.WriteString(p.Path + ": " + p.Message + "\n")
	}
	return b.String()
}

func TestValidateRejectsBadSpecs(t *testing.T) {
	reg := providers.Default()
	if err := Validate(mustParse(t, base), reg); err != nil {
		t.Fatalf("base spec should validate: %v", err)
	}
	cases := map[string]struct{ from, to, want string }{
		"unknown operation":  {"operation: postgres.create_schema", "operation: postgres.nope", "does not declare operation"},
		"unknown param":      {"schema: \"s_${env.short_id}\"", "schema: x, colour: red", "has no parameter \"colour\""},
		"missing required":   {"database: \"${inputs.db}\", ", "", "required parameter \"database\""},
		"bad enum literal":   {"deployment: checkout", "deployment: nope", "must be one of"},
		"unknown input ref":  {"${inputs.db}", "${inputs.nope}", "unknown input \"nope\""},
		"unknown env ref":    {"${env.short_id}", "${env.secret}", "unknown env field"},
		"malformed template": {"${env.short_id}", "${ env }", "malformed template"},
		"unknown dependency": {"depends_on: [a]", "depends_on: [zzz]", "unknown resource \"zzz\""},
		"unknown binding":    {"binding: sim", "binding: nope", "unknown binding"},
		"bad semver":         {"version: 1.2.3", "version: v1", "semantic version"},
		"unknown provider":   {"provider: simulated", "provider: nonesuch", "not installed"},
		"bad default type":   {"default: 3", "default: three", "must be an integer"},
		"bad env constraint": {"bindings:", "constraints: {environment_types: [moon]}\nbindings:", "unknown environment type"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(base, c.from, c.to, 1)
			if src == base {
				t.Fatalf("replacement %q not applied", c.from)
			}
			s, err := Parse([]byte(src))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := problems(Validate(s, reg))
			if !strings.Contains(got, c.want) {
				t.Fatalf("want problem containing %q, got:\n%s", c.want, got)
			}
		})
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	if _, err := Parse([]byte(strings.Replace(base, "kind: Blueprint", "kind: Blueprint\nkinds: oops", 1))); err == nil {
		t.Fatal("unknown top-level field must be rejected")
	}
}

func TestOrderAndCycles(t *testing.T) {
	s := &Spec{Resources: []Resource{{ID: "c", DependsOn: []string{"b"}}, {ID: "a"}, {ID: "b", DependsOn: []string{"a"}}, {ID: "d"}}}
	got, err := Order(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a,d,b,c" && strings.Join(got, ",") != "a,b,c,d" {
		// Kahn with declaration-order ties: a and d are roots (a before d), then b, then c.
		t.Fatalf("order = %v", got)
	}
	s.Resources[1].DependsOn = []string{"c"}
	if _, err := Order(s); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}
	reg := providers.Default()
	cyc := strings.Replace(base, "  - id: a\n", "  - id: a\n    depends_on: [b]\n", 1)
	if got := problems(Validate(mustParse(t, cyc), reg)); !strings.Contains(got, "cycle") {
		t.Fatalf("validate should report cycle, got %s", got)
	}
}

func TestDigestIsStableAcrossFormats(t *testing.T) {
	y := mustParse(t, base)
	d1, canon, err := Digest(y)
	if err != nil {
		t.Fatal(err)
	}
	j, err := FromJSON(canon)
	if err != nil {
		t.Fatal(err)
	}
	d2, _, _ := Digest(j)
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") {
		t.Fatalf("digest differs between YAML and canonical JSON: %s vs %s", d1, d2)
	}
	y.Resources[0].Params["schema"] = "other"
	if d3, _, _ := Digest(y); d3 == d1 {
		t.Fatal("digest must change when the spec changes")
	}
}

func TestInputsAndRender(t *testing.T) {
	s := mustParse(t, base)
	if _, err := ResolveInputs(s, map[string]any{}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing required input should fail, got %v", err)
	}
	if _, err := ResolveInputs(s, map[string]any{"db": "x", "extra": 1}); err == nil {
		t.Fatal("unknown input should fail")
	}
	in, err := ResolveInputs(s, map[string]any{"db": "app", "n": float64(5)})
	if err != nil {
		t.Fatal(err)
	}
	env := Env{ID: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", Name: "pr-42", Type: "preview"}
	p, err := Render(s.Resources[0].Params, in, env)
	if err != nil {
		t.Fatal(err)
	}
	if p["database"] != "app" || p["schema"] != "s_2e3f4a5b" {
		t.Fatalf("render = %v", p)
	}
	p2, _ := Render(s.Resources[1].Params, in, env)
	if v, ok := p2["replicas"].(int64); !ok || v != 5 {
		t.Fatalf("whole-placeholder values keep their type, got %T %v", p2["replicas"], p2["replicas"])
	}
	reg := providers.Default()
	caps, _ := reg.Describe("simulated")
	if err := CheckRendered(caps, "simulated.scale_deployment", p2); err != nil {
		t.Fatal(err)
	}
	if err := CheckRendered(caps, "simulated.scale_deployment", map[string]any{"deployment": "checkout", "replicas": "five"}); err == nil {
		t.Fatal("rendered params must be type-checked")
	}
	pat := mustParse(t, strings.Replace(base, "{name: db, type: string, required: true}", "{name: db, type: string, required: true, pattern: \"^[a-z]+$\"}", 1))
	if _, err := ResolveInputs(pat, map[string]any{"db": "Robert'); DROP"}); err == nil {
		t.Fatal("pattern must be enforced")
	}
}

func TestSignedMessageBindsIdentity(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(priv, SignedMessage("demo", "1.0.0", "sha256:aa"))
	if !ed25519.Verify(pub, SignedMessage("demo", "1.0.0", "sha256:aa"), sig) {
		t.Fatal("signature should verify")
	}
	for _, m := range [][]byte{SignedMessage("demo", "1.0.1", "sha256:aa"), SignedMessage("demo2", "1.0.0", "sha256:aa"), SignedMessage("demo", "1.0.0", "sha256:ab")} {
		if ed25519.Verify(pub, m, sig) {
			t.Fatalf("signature must not verify for %q", m)
		}
	}
}
