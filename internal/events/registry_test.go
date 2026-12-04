package events

import (
	"os"
	"strings"
	"testing"
)

func TestRegistryValidates(t *testing.T) {
	if v, err := Validate("change.created", []byte(`{"change_id":"c","operation":"op"}`)); err != nil || v != 1 {
		t.Fatalf("valid payload: %v %v", v, err)
	}
	for payload, want := range map[string]string{
		`{"operation":"op"}`:               "change_id is required",
		`{"change_id":7,"operation":"op"}`: "change_id is number",
		`[]`:                               "payload is array",
	} {
		if _, err := Validate("change.created", []byte(payload)); err == nil || !strings.Contains(err.Error(), strings.Split(want, " is")[0]) {
			t.Errorf("%s: %v", payload, err)
		}
	}
	if _, err := Validate("nope.unknown", []byte(`{}`)); err == nil {
		t.Fatal("unregistered types are refused")
	}
	big := `{"connection_id":"c","provider":"p","simulated":false,"warnings":"` + strings.Repeat("x", 70<<10) + `"}`
	if _, err := Validate("discovery.completed", shrink("discovery.completed", []byte(big))); err != nil {
		t.Fatalf("shrunk payload must stay valid: %v", err)
	}
}

func TestCompatibility(t *testing.T) {
	old, err := ParseSchemas(os.DirFS("../../api"), "events")
	if err != nil {
		t.Fatal(err)
	}
	if p := Compatibility(old, old); len(p) != 0 {
		t.Fatalf("identical sets: %v", p)
	}
	cur, _ := ParseSchemas(os.DirFS("../../api"), "events")
	s := cur["change.created"].Versions[1]
	s.Required = append(s.Required, "actor")
	delete(s.Properties, "operation")
	cur["change.status_changed"].Versions[1].Properties["from"] = &Schema{Type: "integer"}
	delete(cur, "entity.governed")
	p := strings.Join(Compatibility(old, cur), "\n")
	for _, want := range []string{"new required field actor", "property operation removed", "changed type string -> integer", "entity.governed v1: schema removed"} {
		if !strings.Contains(p, want) {
			t.Errorf("missing %q in\n%s", want, p)
		}
	}
}
