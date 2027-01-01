package provider

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Undo describes one way to take a change back: another operation of the same provider, with
// parameters taken from what was asked for and from what the plan recorded as the state before.
// The host never runs it directly. It opens an ordinary change request, so the undo is planned
// against the real target, checked by policy, approved and verified like any other change.
//
// A string value that starts with "$" is a reference: "$param:name" is a parameter of the original
// change, and "$fact:name" or "$fact:name.field" is a fact of its plan. "$?param:name" and
// "$?fact:name" are left out when there is no such value; without the question mark, a missing
// value means that this way does not apply. Nil and the empty string count as missing.
type Undo struct {
	Operation string         `json:"operation"`
	Params    map[string]any `json:"params"`
	// When must hold for this way to apply. Keys are references; a nil value means "missing".
	When map[string]any `json:"when,omitempty"`
	// Values translates a parameter's value, for providers that report a state in other words than
	// they accept it. A value that is not listed means that this way does not apply.
	Values map[string]map[string]any `json:"values,omitempty"`
}

// UndoWith is an Undo with the given operation. Each argument is "name", which copies the original
// parameter of that name, or "name=reference".
func UndoWith(operation string, params ...string) Undo {
	u := Undo{Operation: operation, Params: map[string]any{}}
	for _, p := range params {
		name, ref, ok := strings.Cut(p, "=")
		if !ok {
			ref = "$param:" + name
		}
		u.Params[name] = ref
	}
	return u
}

// UndoBy is the common case of a single way to undo.
func UndoBy(operation string, params ...string) []Undo { return []Undo{UndoWith(operation, params...)} }

// Resolve fills in the way to undo a change that asked for params and whose plan recorded facts.
// It returns false when this way does not apply.
func (u Undo) Resolve(params, facts map[string]any) (ChangeRequest, bool) {
	in := map[string]map[string]any{"param": plain(params), "fact": plain(facts)}
	for ref, want := range u.When {
		got, ok := lookup(in, ref)
		if want == nil {
			if ok {
				return ChangeRequest{}, false
			}
			continue
		}
		w := plain(map[string]any{"v": want})["v"]
		if !ok || !reflect.DeepEqual(got, w) {
			return ChangeRequest{}, false
		}
	}
	out := ChangeRequest{Operation: u.Operation, Params: map[string]any{}}
	for name, v := range u.Params {
		if ref, isRef := v.(string); isRef && strings.HasPrefix(ref, "$") {
			optional := strings.HasPrefix(ref, "$?")
			got, ok := lookup(in, ref)
			if !ok {
				if optional {
					continue
				}
				return ChangeRequest{}, false
			}
			v = got
		}
		if m, ok := u.Values[name]; ok {
			if v, ok = m[fmt.Sprint(v)]; !ok {
				return ChangeRequest{}, false
			}
		}
		out.Params[name] = v
	}
	return out, true
}

// ResolveUndo returns the first way to undo the change that applies and that the provider accepts:
// the operation is declared, required parameters are there, and listed values are allowed.
func (c Capabilities) ResolveUndo(op OperationSpec, params, facts map[string]any) (ChangeRequest, bool) {
	for _, u := range op.Undo {
		r, ok := u.Resolve(params, facts)
		if !ok {
			continue
		}
		if spec, ok := c.Operation(r.Operation); ok && accepts(spec, r.Params) {
			return r, true
		}
	}
	return ChangeRequest{}, false
}

func accepts(spec OperationSpec, params map[string]any) bool {
	for _, p := range spec.Params {
		v, ok := params[p.Name]
		if !ok {
			if p.Required {
				return false
			}
			continue
		}
		if len(p.Enum) > 0 && !slices.Contains(p.Enum, fmt.Sprint(v)) {
			return false
		}
	}
	return true
}

// plain gives a map the types that a JSON round trip would, so that a fact compares and resolves
// the same way before and after it was stored.
func plain(m map[string]any) map[string]any {
	out := map[string]any{}
	if b, err := json.Marshal(m); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func lookup(in map[string]map[string]any, ref string) (any, bool) {
	kind, path, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(ref, "$"), "?"), ":")
	var v any = in[kind]
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, v != nil && v != ""
}
