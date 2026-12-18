// Package contract checks API contracts (CAP-CQS-014). It reads OpenAPI 3 and Swagger 2.0
// documents (JSON or YAML), reports which changes between two versions would break existing
// consumers, and verifies a running provider against a document by calling its read
// operations and validating each response against the documented schema.
package contract

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxSpecBytes bounds a contract document.
const MaxSpecBytes = 8 << 20

// Schema is a simplified JSON schema.
type Schema struct {
	Type       string             `json:"type,omitempty"`
	Format     string             `json:"format,omitempty"`
	Properties map[string]*Schema `json:"properties,omitempty"`
	Required   []string           `json:"required,omitempty"`
	Items      *Schema            `json:"items,omitempty"`
	Enum       []string           `json:"enum,omitempty"`
	Nullable   bool               `json:"nullable,omitempty"`
	Additional bool               `json:"-"` // additionalProperties (maps)
}

// Param is an operation parameter.
type Param struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Type     string `json:"type"`
}

// Operation is one method on one path.
type Operation struct {
	Method       string             `json:"method"`
	Path         string             `json:"path"`
	ID           string             `json:"operation_id,omitempty"`
	Params       []Param            `json:"params"`
	Body         *Schema            `json:"body,omitempty"`
	BodyRequired bool               `json:"body_required"`
	Responses    map[string]*Schema `json:"responses"` // status -> schema (nil when no JSON body)
}

// Spec is a parsed contract.
type Spec struct {
	Title      string                `json:"title"`
	Version    string                `json:"version"`
	Format     string                `json:"format"` // openapi-3 | swagger-2
	BasePath   string                `json:"base_path"`
	Operations map[string]*Operation `json:"operations"` // "GET /users/{}"
}

var paramRe = regexp.MustCompile(`\{[^}]+\}`)

func opKey(method, path string) string {
	return strings.ToUpper(method) + " " + paramRe.ReplaceAllString(path, "{}")
}

type parser struct {
	root  map[string]any
	refs  string // "#/components/schemas/" or "#/definitions/"
	depth int
}

func (p *parser) resolve(m map[string]any, seen map[string]bool) (map[string]any, string) {
	for i := 0; i < 8; i++ {
		ref, ok := m["$ref"].(string)
		if !ok {
			return m, ""
		}
		if seen[ref] {
			return nil, ref
		}
		seen[ref] = true
		parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
		var cur any = p.root
		for _, part := range parts {
			cm, ok := cur.(map[string]any)
			if !ok {
				return nil, ref
			}
			cur = cm[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
		}
		nm, ok := cur.(map[string]any)
		if !ok {
			return nil, ref
		}
		m = nm
	}
	return m, ""
}

func (p *parser) schema(v any, seen map[string]bool, depth int) *Schema {
	m, ok := v.(map[string]any)
	if !ok || depth > 12 {
		return nil
	}
	cp := map[string]bool{}
	for k := range seen {
		cp[k] = true
	}
	m, cyc := p.resolve(m, cp)
	if m == nil {
		if cyc != "" {
			return &Schema{Type: "object"} // recursive type: compared by name only
		}
		return nil
	}
	s := &Schema{}
	s.Type, _ = m["type"].(string)
	if ts, ok := m["type"].([]any); ok { // OpenAPI 3.1 ["string","null"]
		for _, t := range ts {
			if t == "null" {
				s.Nullable = true
			} else if str, ok := t.(string); ok {
				s.Type = str
			}
		}
	}
	s.Format, _ = m["format"].(string)
	if n, ok := m["nullable"].(bool); ok && n {
		s.Nullable = true
	}
	if n, ok := m["x-nullable"].(bool); ok && n {
		s.Nullable = true
	}
	for _, e := range asList(m["enum"]) {
		s.Enum = append(s.Enum, fmt.Sprint(e))
	}
	for _, r := range asList(m["required"]) {
		if str, ok := r.(string); ok {
			s.Required = append(s.Required, str)
		}
	}
	if props, ok := m["properties"].(map[string]any); ok {
		s.Properties = map[string]*Schema{}
		for k, pv := range props {
			s.Properties[k] = p.schema(pv, cp, depth+1)
		}
		if s.Type == "" {
			s.Type = "object"
		}
	}
	if ap, ok := m["additionalProperties"]; ok && ap != false {
		s.Additional = true
		if s.Type == "" {
			s.Type = "object"
		}
	}
	if it, ok := m["items"]; ok {
		s.Items = p.schema(it, cp, depth+1)
		if s.Type == "" {
			s.Type = "array"
		}
	}
	for _, key := range []string{"allOf"} {
		for _, part := range asList(m[key]) {
			sub := p.schema(part, cp, depth+1)
			if sub == nil {
				continue
			}
			if s.Type == "" {
				s.Type = sub.Type
			}
			for k, v := range sub.Properties {
				if s.Properties == nil {
					s.Properties = map[string]*Schema{}
				}
				s.Properties[k] = v
			}
			s.Required = append(s.Required, sub.Required...)
		}
	}
	sort.Strings(s.Required)
	return s
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// Parse reads an OpenAPI 3 or Swagger 2.0 document.
func Parse(raw []byte) (*Spec, error) {
	if len(raw) > MaxSpecBytes {
		return nil, fmt.Errorf("contract is larger than %d bytes", MaxSpecBytes)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		var y any
		if yerr := yaml.Unmarshal(raw, &y); yerr != nil {
			return nil, fmt.Errorf("contract is neither JSON nor YAML: %v", yerr)
		}
		b, err := json.Marshal(normalizeYAML(y))
		if err != nil {
			return nil, fmt.Errorf("contract YAML cannot be represented as JSON: %v", err)
		}
		if err := json.Unmarshal(b, &root); err != nil {
			return nil, fmt.Errorf("contract must be an object")
		}
	}
	s := &Spec{Operations: map[string]*Operation{}}
	p := &parser{root: root}
	switch {
	case strings.HasPrefix(fmt.Sprint(root["openapi"]), "3."):
		s.Format, p.refs = "openapi-3", "#/components/schemas/"
		if servers := asList(root["servers"]); len(servers) > 0 {
			if sm, ok := servers[0].(map[string]any); ok {
				u, _ := sm["url"].(string)
				if i := strings.Index(u, "://"); i >= 0 {
					if j := strings.Index(u[i+3:], "/"); j >= 0 {
						u = u[i+3+j:]
					} else {
						u = ""
					}
				}
				s.BasePath = strings.TrimRight(u, "/")
			}
		}
	case fmt.Sprint(root["swagger"]) == "2.0":
		s.Format, p.refs = "swagger-2", "#/definitions/"
		s.BasePath, _ = root["basePath"].(string)
		s.BasePath = strings.TrimRight(s.BasePath, "/")
	default:
		return nil, fmt.Errorf("not an OpenAPI 3 or Swagger 2.0 document")
	}
	if info, ok := root["info"].(map[string]any); ok {
		s.Title, _ = info["title"].(string)
		s.Version = fmt.Sprint(info["version"])
	}
	paths, _ := root["paths"].(map[string]any)
	for path, pv := range paths {
		pm, ok := pv.(map[string]any)
		if !ok {
			continue
		}
		common := asList(pm["parameters"])
		for _, method := range []string{"get", "put", "post", "delete", "patch", "head", "options"} {
			om, ok := pm[method].(map[string]any)
			if !ok {
				continue
			}
			op := &Operation{Method: strings.ToUpper(method), Path: path, Params: []Param{}, Responses: map[string]*Schema{}}
			op.ID, _ = om["operationId"].(string)
			for _, raw := range append(append([]any{}, common...), asList(om["parameters"])...) {
				prm, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				prm, _ = p.resolve(prm, map[string]bool{})
				if prm == nil {
					continue
				}
				in, _ := prm["in"].(string)
				name, _ := prm["name"].(string)
				req, _ := prm["required"].(bool)
				if in == "body" { // Swagger 2 body parameter
					op.Body, op.BodyRequired = p.schema(prm["schema"], map[string]bool{}, 0), req
					continue
				}
				if in == "formData" {
					continue
				}
				typ, _ := prm["type"].(string)
				if sch := p.schema(prm["schema"], map[string]bool{}, 0); sch != nil && typ == "" {
					typ = sch.Type
				}
				op.Params = append(op.Params, Param{Name: name, In: in, Required: req || in == "path", Type: typ})
			}
			if rb, ok := om["requestBody"].(map[string]any); ok {
				rb, _ = p.resolve(rb, map[string]bool{})
				if rb != nil {
					op.BodyRequired, _ = rb["required"].(bool)
					op.Body = p.schema(jsonContent(rb), map[string]bool{}, 0)
				}
			}
			if rs, ok := om["responses"].(map[string]any); ok {
				for code, rv := range rs {
					rm, ok := rv.(map[string]any)
					if !ok {
						continue
					}
					rm, _ = p.resolve(rm, map[string]bool{})
					if rm == nil {
						continue
					}
					if s.Format == "swagger-2" {
						op.Responses[code] = p.schema(rm["schema"], map[string]bool{}, 0)
					} else {
						op.Responses[code] = p.schema(jsonContent(rm), map[string]bool{}, 0)
					}
				}
			}
			sort.Slice(op.Params, func(i, j int) bool { return op.Params[i].In+op.Params[i].Name < op.Params[j].In+op.Params[j].Name })
			s.Operations[opKey(method, path)] = op
		}
	}
	if len(s.Operations) == 0 {
		return nil, fmt.Errorf("contract has no operations")
	}
	return s, nil
}

func jsonContent(m map[string]any) any {
	content, ok := m["content"].(map[string]any)
	if !ok {
		return nil
	}
	for ct, v := range content {
		if strings.Contains(ct, "json") {
			if cm, ok := v.(map[string]any); ok {
				return cm["schema"]
			}
		}
	}
	return nil
}

// normalizeYAML turns map[string]any trees from yaml.v3 into JSON-compatible values.
func normalizeYAML(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = normalizeYAML(e)
		}
		return x
	case map[any]any:
		out := map[string]any{}
		for k, e := range x {
			out[fmt.Sprint(k)] = normalizeYAML(e)
		}
		return out
	case []any:
		for i, e := range x {
			x[i] = normalizeYAML(e)
		}
		return x
	}
	return v
}
