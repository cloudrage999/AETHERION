package events

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"sync"

	apispec "github.com/aetherion/aetherion/api"
)

// Schema is the subset of JSON Schema the registry enforces: object payloads with
// required fields and typed properties.
type Schema struct {
	Title       string             `json:"title"`
	Description string             `json:"description,omitempty"`
	Type        string             `json:"type"`
	Required    []string           `json:"required,omitempty"`
	Properties  map[string]*Schema `json:"properties,omitempty"`
	Items       *Schema            `json:"items,omitempty"`
}

// Registered is one event type and its schema versions.
type Registered struct {
	Type     string          `json:"type"`
	Latest   int             `json:"latest"`
	Versions map[int]*Schema `json:"versions"`
}

var (
	regOnce sync.Once
	reg     map[string]*Registered
	regErr  error
	fileRe  = regexp.MustCompile(`^([a-z_]+\.[a-z_]+)\.v([0-9]+)\.json$`)
)

// ParseSchemas loads every schema file in fsys (used by the registry and the CI compatibility check).
func ParseSchemas(fsys fs.FS, dir string) (map[string]*Registered, error) {
	out := map[string]*Registered{}
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		m := fileRe.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("event schema %s: name must be <domain>.<event>.v<N>.json", e.Name())
		}
		b, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		var s Schema
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("event schema %s: %w", e.Name(), err)
		}
		if s.Type != "object" {
			return nil, fmt.Errorf("event schema %s: payload must be an object", e.Name())
		}
		v, _ := strconv.Atoi(m[2])
		r := out[m[1]]
		if r == nil {
			r = &Registered{Type: m[1], Versions: map[int]*Schema{}}
			out[m[1]] = r
		}
		r.Versions[v] = &s
		r.Latest = max(r.Latest, v)
	}
	return out, nil
}

func registry() (map[string]*Registered, error) {
	regOnce.Do(func() { reg, regErr = ParseSchemas(apispec.Events, "events") })
	return reg, regErr
}

// Types lists the registered event types.
func Types() ([]Registered, error) {
	r, err := registry()
	if err != nil {
		return nil, err
	}
	out := make([]Registered, 0, len(r))
	for _, x := range r {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out, nil
}

// ErrSchema is a payload that does not match its registered schema.
type ErrSchema struct{ Type, Problem string }

func (e *ErrSchema) Error() string { return "event " + e.Type + ": " + e.Problem }

// Validate checks payload against the latest schema of typ and returns that version.
// Unregistered types are refused: every event is a published contract.
func Validate(typ string, payload []byte) (int, error) {
	r, err := registry()
	if err != nil {
		return 0, err
	}
	x, ok := r[typ]
	if !ok {
		return 0, &ErrSchema{typ, "type is not registered in api/events"}
	}
	var v any
	if err := json.Unmarshal(payload, &v); err != nil {
		return 0, &ErrSchema{typ, err.Error()}
	}
	if p := check(x.Versions[x.Latest], v, "payload"); p != "" {
		return 0, &ErrSchema{typ, p}
	}
	return x.Latest, nil
}

func jsonKind(v any) string {
	switch n := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if n == float64(int64(n)) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func check(s *Schema, v any, path string) string {
	if s == nil {
		return ""
	}
	k := jsonKind(v)
	if s.Type != "" && s.Type != k && !(s.Type == "number" && k == "integer") {
		return fmt.Sprintf("%s is %s, schema says %s", path, k, s.Type)
	}
	switch k {
	case "object":
		m := v.(map[string]any)
		for _, r := range s.Required {
			if _, ok := m[r]; !ok {
				return fmt.Sprintf("%s.%s is required", path, r)
			}
		}
		for name, ps := range s.Properties {
			if pv, ok := m[name]; ok {
				if p := check(ps, pv, path+"."+name); p != "" {
					return p
				}
			}
		}
	case "array":
		for i, it := range v.([]any) {
			if p := check(s.Items, it, path+"["+strconv.Itoa(i)+"]"); p != "" {
				return p
			}
		}
	}
	return ""
}

// Compatibility reports breaking differences between an old and a new set of schemas.
// Within a version: no schema may disappear, no property may be removed or change type,
// and no new required field may be added. Breaking changes need a new version file.
func Compatibility(old, cur map[string]*Registered) []string {
	var out []string
	for typ, o := range old {
		c, ok := cur[typ]
		for v, os := range o.Versions {
			if !ok || c.Versions[v] == nil {
				out = append(out, fmt.Sprintf("%s v%d: schema removed (versions are permanent)", typ, v))
				continue
			}
			cs := c.Versions[v]
			for name, op := range os.Properties {
				cp, ok := cs.Properties[name]
				switch {
				case !ok:
					out = append(out, fmt.Sprintf("%s v%d: property %s removed", typ, v, name))
				case cp.Type != op.Type:
					out = append(out, fmt.Sprintf("%s v%d: property %s changed type %s -> %s", typ, v, name, op.Type, cp.Type))
				}
			}
			was := map[string]bool{}
			for _, r := range os.Required {
				was[r] = true
			}
			for _, r := range cs.Required {
				if !was[r] {
					out = append(out, fmt.Sprintf("%s v%d: new required field %s", typ, v, r))
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// shrink keeps only the schema's required fields of an oversized payload and marks it
// truncated, so consumers still get a valid event that references the subject.
func shrink(typ string, b []byte) []byte {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	out := map[string]any{"truncated": true}
	if r, err := registry(); err == nil {
		if x, ok := r[typ]; ok {
			for _, k := range x.Versions[x.Latest].Required {
				out[k] = m[k]
			}
		}
	}
	nb, _ := json.Marshal(out)
	return nb
}
