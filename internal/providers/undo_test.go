package providers

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestUndoDeclarations checks every declared way to undo against the operations it refers to, so
// that an undo cannot name a parameter or a recorded fact that does not exist.
func TestUndoDeclarations(t *testing.T) {
	sources := map[string]string{} // package directory to its source
	dirs, err := filepath.Glob("../../providers/*")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		files, _ := filepath.Glob(d + "/*.go")
		for _, f := range files {
			if !strings.HasSuffix(f, "_test.go") {
				b, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				sources[d] += string(b)
			}
		}
	}
	n := 0
	for _, c := range Default().All() {
		for _, op := range c.Operations {
			src := ""
			for _, s := range sources {
				if strings.Contains(s, `Name: "`+op.Name+`"`) {
					src = s
				}
			}
			for _, u := range op.Undo {
				n++
				checkUndo(t, c, op, u, src)
			}
		}
	}
	if n < 60 {
		t.Fatalf("only %d undo declarations found", n)
	}
}

func checkUndo(t *testing.T, c provider.Capabilities, op provider.OperationSpec, u provider.Undo, src string) {
	t.Helper()
	target, ok := c.Operation(u.Operation)
	if !ok {
		t.Errorf("%s: undo uses %s, which %s does not declare", op.Name, u.Operation, c.Name)
		return
	}
	find := func(s provider.OperationSpec, name string) *provider.ParamSpec {
		for i := range s.Params {
			if s.Params[i].Name == name {
				return &s.Params[i]
			}
		}
		return nil
	}
	ref := func(v any, required bool) {
		s, _ := v.(string)
		if !strings.HasPrefix(s, "$") {
			return
		}
		optional := strings.HasPrefix(s, "$?")
		kind, path, _ := strings.Cut(strings.TrimLeft(s, "$?"), ":")
		switch kind {
		case "param":
			p := find(op, path)
			if p == nil {
				t.Errorf("%s: undo refers to %s, which is not a parameter", op.Name, path)
			} else if !p.Required && !optional && required {
				t.Errorf("%s: undo needs %s, which is optional", op.Name, path)
			}
		case "fact":
			for _, part := range strings.Split(path, ".") {
				if !strings.Contains(src, `"`+part+`"`) && !strings.Contains(src, `"`+part+`,omitempty"`) && part != "package" {
					t.Errorf("%s: undo refers to the fact %s, which the provider does not record", op.Name, path)
				}
			}
		default:
			t.Errorf("%s: undo has the unknown reference %q", op.Name, s)
		}
	}
	for name, v := range u.Params {
		if find(target, name) == nil {
			t.Errorf("%s: undo sets %s, which %s does not take", op.Name, name, u.Operation)
		}
		ref(v, true)
	}
	for _, p := range target.Params {
		if _, ok := u.Params[p.Name]; p.Required && !ok {
			t.Errorf("%s: undo leaves out %s, which %s requires", op.Name, p.Name, u.Operation)
		}
	}
	for k := range u.When {
		ref(k, false)
	}
	for name := range u.Values {
		if _, ok := u.Params[name]; !ok {
			t.Errorf("%s: undo translates %s, which it does not set", op.Name, name)
		}
	}
}

func TestUndoResolution(t *testing.T) {
	r := Default()
	for _, x := range []struct {
		name, provider, op string
		params, facts      map[string]any
		want               string // "" when there is no way
		check              map[string]any
	}{
		{"changed record set gets its old values", "powerdns", "dns.upsert_rrset", m("zone", "a.", "name", "w.a.", "type", "A", "ttl", 60, "records", []string{"2"}),
			m("current", []string{"1"}, "current_ttl", 300), "dns.upsert_rrset", m("ttl", float64(300))},
		{"new record set is deleted", "powerdns", "dns.upsert_rrset", m("zone", "a.", "name", "w.a.", "type", "A", "ttl", 60, "records", []string{"2"}),
			m("desired", []string{"2"}), "dns.delete_rrset", m("name", "w.a.")},
		{"provider words are translated", "gcp", "gcp.set_instance_state", m("zone", "z", "instance", "i", "state", "terminated"),
			m("previous_state", "RUNNING"), "gcp.set_instance_state", m("state", "running")},
		{"a state that cannot be asked for", "aws", "aws.set_instance_state", m("region", "r", "instance_id", "i", "state", "running"),
			m("previous_state", "stopping"), "", nil},
		{"opposite value", "postgresql", "postgres.set_read_only", m("read_only", true), nil, "postgres.set_read_only", m("read_only", false)},
		{"a tuple that was there before stays", "openfga", "openfga.write_tuples", m("store", "s", "writes", []any{1}),
			m("already_present", 1, "already_absent", 0), "", nil},
		{"tuples are swapped", "openfga", "openfga.write_tuples", m("store", "s", "writes", []any{"x"}),
			m("already_present", 0, "already_absent", 0), "openfga.write_tuples", m("deletes", []any{"x"})},
		{"a rule with settings we cannot write is not replaced by none", "forgejo", "forgejo.set_branch_protection", m("owner", "o", "name", "n", "branch", "b"),
			m("previous_rule", m("enable_approvals_whitelist", true, "required_approvals", 1)), "", nil},
		{"dropped data cannot come back", "postgresql", "postgres.drop_schema", m("database", "d", "schema", "s"), nil, "", nil},
	} {
		c, ok := r.Describe(x.provider)
		if !ok {
			t.Fatal(x.provider)
		}
		op, ok := c.Operation(x.op)
		if !ok {
			t.Fatal(x.op)
		}
		got, ok := c.ResolveUndo(op, x.params, x.facts)
		if ok != (x.want != "") || got.Operation != x.want {
			t.Errorf("%s: %v %v", x.name, got, ok)
			continue
		}
		for k, v := range x.check {
			if b, w := js(got.Params[k]), js(v); b != w {
				t.Errorf("%s: %s is %s, want %s", x.name, k, b, w)
			}
		}
	}
}

func m(kv ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

// TestNoNullLists: a provider without operations once stopped the console's form for new
// connections from opening.
func TestNoNullLists(t *testing.T) {
	for _, c := range Default().All() {
		b := js(c)
		for _, k := range []string{"operations", "config", "limitations", "tested_versions", "catalog_ids", "params"} {
			if strings.Contains(b, `"`+k+`":null`) {
				t.Errorf("%s: %s is null", c.Name, k)
			}
		}
	}
}
