package devportal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Doc is a parsed OpenAPI 3.x document.
type Doc struct {
	raw     map[string]any
	OpenAPI string
	Title   string
	Version string
}

// ParseOpenAPI reads an OpenAPI 3.0 or 3.1 document in JSON or YAML.
func ParseOpenAPI(b []byte) (*Doc, error) {
	if len(b) == 0 {
		return nil, bad("the document is empty")
	}
	if len(b) > 8<<20 {
		return nil, bad("the document is larger than 8 MiB")
	}
	var m map[string]any
	b = bytes.TrimSpace(b)
	if b[0] == '{' {
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, bad("invalid JSON: %v", err)
		}
	} else {
		var y any
		if err := yaml.Unmarshal(b, &y); err != nil {
			return nil, bad("invalid YAML: %v", err)
		}
		norm, err := normalize(y)
		if err != nil {
			return nil, err
		}
		var ok bool
		if m, ok = norm.(map[string]any); !ok {
			return nil, bad("the document is not an object")
		}
	}
	v, _ := m["openapi"].(string)
	if !strings.HasPrefix(v, "3.0") && !strings.HasPrefix(v, "3.1") {
		if _, sw := m["swagger"]; sw {
			return nil, bad("Swagger 2.0 is not supported; convert it to OpenAPI 3")
		}
		return nil, bad("only OpenAPI 3.0 and 3.1 documents are supported")
	}
	info, _ := m["info"].(map[string]any)
	d := &Doc{raw: m, OpenAPI: v}
	d.Title, _ = info["title"].(string)
	d.Version = fmt.Sprint(info["version"])
	if info == nil || d.Version == "" || d.Version == "<nil>" {
		return nil, bad("info.version is required")
	}
	if _, ok := m["paths"].(map[string]any); !ok {
		if _, wh := m["webhooks"]; !wh {
			return nil, bad("the document has no paths")
		}
	}
	return d, nil
}

// normalize turns YAML's map[string]any / map[any]any trees into JSON-compatible values.
func normalize(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			n, err := normalize(vv)
			if err != nil {
				return nil, err
			}
			x[k] = n
		}
		return x, nil
	case map[any]any:
		out := map[string]any{}
		for k, vv := range x {
			n, err := normalize(vv)
			if err != nil {
				return nil, err
			}
			out[fmt.Sprint(k)] = n
		}
		return out, nil
	case []any:
		for i, vv := range x {
			n, err := normalize(vv)
			if err != nil {
				return nil, err
			}
			x[i] = n
		}
		return x, nil
	case int:
		return float64(x), nil
	case int64:
		return float64(x), nil
	case uint64:
		return float64(x), nil
	}
	return v, nil
}

// JSON returns the document as JSON.
func (d *Doc) JSON() []byte {
	b, _ := json.Marshal(d.raw)
	return b
}

// Param is an operation parameter.
type Param struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Type     string `json:"type,omitempty"`
}

// Operation is one method on one path.
type Operation struct {
	Method       string   `json:"method"`
	Path         string   `json:"path"`
	OperationID  string   `json:"operation_id,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Deprecated   bool     `json:"deprecated,omitempty"`
	Params       []Param  `json:"params"`
	BodyRequired bool     `json:"body_required,omitempty"`
	Responses    []string `json:"responses"`
	Security     bool     `json:"secured"`
}

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// resolve follows a local $ref ("#/components/...") up to 20 hops.
func (d *Doc) resolve(v any) any {
	for i := 0; i < 20; i++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, ok := m["$ref"].(string)
		if !ok || !strings.HasPrefix(ref, "#/") {
			return v
		}
		var cur any = d.raw
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			cm, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			cur = cm[part]
		}
		v = cur
	}
	return v
}

// Operations lists the document's operations sorted by path and method.
func (d *Doc) Operations() []Operation {
	paths, _ := d.raw["paths"].(map[string]any)
	globalSec := d.raw["security"] != nil
	out := []Operation{}
	for p, pv := range paths {
		pi, _ := d.resolve(pv).(map[string]any)
		var shared []any
		if ps, ok := pi["parameters"].([]any); ok {
			shared = ps
		}
		for _, m := range methods {
			ov, ok := pi[m].(map[string]any)
			if !ok {
				continue
			}
			op := Operation{Method: strings.ToUpper(m), Path: p, Params: []Param{}, Responses: []string{}, Security: globalSec}
			op.OperationID, _ = ov["operationId"].(string)
			op.Summary, _ = ov["summary"].(string)
			op.Deprecated, _ = ov["deprecated"].(bool)
			for _, t := range asList(ov["tags"]) {
				op.Tags = append(op.Tags, fmt.Sprint(t))
			}
			if sec, ok := ov["security"].([]any); ok {
				op.Security = len(sec) > 0
			}
			seen := map[string]bool{}
			own := asList(ov["parameters"])
			for _, pv := range append(own, shared...) {
				pm, _ := d.resolve(pv).(map[string]any)
				if pm == nil {
					continue
				}
				pr := Param{Name: fmt.Sprint(pm["name"]), In: fmt.Sprint(pm["in"])}
				if seen[pr.In+":"+pr.Name] {
					continue // operation-level parameters override path-level ones
				}
				seen[pr.In+":"+pr.Name] = true
				pr.Required, _ = pm["required"].(bool)
				if pr.In == "path" {
					pr.Required = true
				}
				if sch, ok := d.resolve(pm["schema"]).(map[string]any); ok {
					pr.Type = typeOf(sch)
				}
				op.Params = append(op.Params, pr)
			}
			sort.Slice(op.Params, func(i, j int) bool { return op.Params[i].In+op.Params[i].Name < op.Params[j].In+op.Params[j].Name })
			if rb, ok := d.resolve(ov["requestBody"]).(map[string]any); ok {
				op.BodyRequired, _ = rb["required"].(bool)
			}
			if rs, ok := ov["responses"].(map[string]any); ok {
				for code := range rs {
					op.Responses = append(op.Responses, code)
				}
				sort.Strings(op.Responses)
			}
			out = append(out, op)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return slices.Index(methods, strings.ToLower(out[i].Method)) < slices.Index(methods, strings.ToLower(out[j].Method))
	})
	return out
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func typeOf(s map[string]any) string {
	switch t := s["type"].(type) {
	case string:
		return t
	case []any:
		parts := []string{}
		for _, x := range t {
			parts = append(parts, fmt.Sprint(x))
		}
		return strings.Join(parts, "|")
	}
	return ""
}

// ---- breaking-change detection ----

// Change is one difference between two versions of an API.
type Change struct {
	Kind      string `json:"kind"`
	Operation string `json:"operation"`
	Detail    string `json:"detail"`
	Breaking  bool   `json:"breaking"`
}

// Compare lists what changed from old to new, marking changes that break existing clients:
// removed operations, removed success responses, new required parameters or request bodies,
// and parameters whose type changed.
func Compare(old, new *Doc) []Change {
	out := []Change{}
	key := func(o Operation) string { return o.Method + " " + o.Path }
	om, nm := map[string]Operation{}, map[string]Operation{}
	for _, o := range old.Operations() {
		om[key(o)] = o
	}
	for _, o := range new.Operations() {
		nm[key(o)] = o
	}
	for k, o := range om {
		n, ok := nm[k]
		if !ok {
			out = append(out, Change{Kind: "operation_removed", Operation: k, Detail: "the operation was removed", Breaking: true})
			continue
		}
		for _, r := range o.Responses {
			if strings.HasPrefix(r, "2") && !slices.Contains(n.Responses, r) {
				out = append(out, Change{Kind: "response_removed", Operation: k, Detail: "success response " + r + " was removed", Breaking: true})
			}
		}
		op := map[string]Param{}
		for _, p := range o.Params {
			op[p.In+":"+p.Name] = p
		}
		for _, p := range n.Params {
			prev, existed := op[p.In+":"+p.Name]
			switch {
			case !existed && p.Required:
				out = append(out, Change{Kind: "required_param_added", Operation: k, Detail: fmt.Sprintf("new required %s parameter %q", p.In, p.Name), Breaking: true})
			case !existed:
				out = append(out, Change{Kind: "optional_param_added", Operation: k, Detail: fmt.Sprintf("new optional %s parameter %q", p.In, p.Name)})
			case existed && !prev.Required && p.Required:
				out = append(out, Change{Kind: "param_now_required", Operation: k, Detail: fmt.Sprintf("%s parameter %q became required", p.In, p.Name), Breaking: true})
			case existed && prev.Type != "" && p.Type != "" && prev.Type != p.Type:
				out = append(out, Change{Kind: "param_type_changed", Operation: k, Detail: fmt.Sprintf("%s parameter %q changed from %s to %s", p.In, p.Name, prev.Type, p.Type), Breaking: true})
			}
		}
		if !o.BodyRequired && n.BodyRequired {
			out = append(out, Change{Kind: "body_now_required", Operation: k, Detail: "the request body became required", Breaking: true})
		}
		if !o.Deprecated && n.Deprecated {
			out = append(out, Change{Kind: "deprecated", Operation: k, Detail: "the operation was deprecated"})
		}
	}
	for k := range nm {
		if _, ok := om[k]; !ok {
			out = append(out, Change{Kind: "operation_added", Operation: k, Detail: "new operation"})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Breaking != out[j].Breaking {
			return out[i].Breaking
		}
		return out[i].Operation+out[i].Kind < out[j].Operation+out[j].Kind
	})
	return out
}

// ---- contract checks ----

// Interaction is one recorded request and response, for example from an integration test run.
type Interaction struct {
	Name         string `json:"name"`
	Method       string `json:"method"`
	Path         string `json:"path"` // concrete path, e.g. /orders/42
	Status       int    `json:"status"`
	ContentType  string `json:"content_type"`
	ResponseBody any    `json:"response_body"`
}

// Result is the verdict for one interaction.
type Result struct {
	Name      string   `json:"name"`
	Operation string   `json:"operation,omitempty"`
	Passed    bool     `json:"passed"`
	Problems  []string `json:"problems"`
}

func pathRegexp(tmpl string) *regexp.Regexp {
	parts := strings.Split(tmpl, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			parts[i] = `[^/]+`
		} else {
			parts[i] = regexp.QuoteMeta(p)
		}
	}
	return regexp.MustCompile("^" + strings.Join(parts, "/") + "$")
}

// Check validates interactions against the document: the operation must exist, the status
// must be declared (or covered by a range or default), and a JSON body must match the
// declared schema (type, required, properties, items, enum, nullable, oneOf/anyOf/allOf).
func (d *Doc) Check(in []Interaction) []Result {
	ops := d.Operations()
	paths, _ := d.raw["paths"].(map[string]any)
	out := []Result{}
	for i, it := range in {
		r := Result{Name: it.Name, Problems: []string{}}
		if r.Name == "" {
			r.Name = fmt.Sprintf("#%d %s %s", i+1, it.Method, it.Path)
		}
		path := it.Path
		if j := strings.IndexAny(path, "?#"); j >= 0 {
			path = path[:j]
		}
		var match *Operation
		// Prefer literal paths over templated ones, as OpenAPI requires.
		for _, literal := range []bool{true, false} {
			for k := range ops {
				o := &ops[k]
				if !strings.EqualFold(o.Method, it.Method) || strings.Contains(o.Path, "{") == literal {
					continue
				}
				if pathRegexp(o.Path).MatchString(path) {
					match = o
					break
				}
			}
			if match != nil {
				break
			}
		}
		if match == nil {
			r.Problems = append(r.Problems, fmt.Sprintf("no operation %s %s in the contract", strings.ToUpper(it.Method), path))
			out = append(out, r)
			continue
		}
		r.Operation = match.Method + " " + match.Path
		pi, _ := d.resolve(paths[match.Path]).(map[string]any)
		ov, _ := pi[strings.ToLower(match.Method)].(map[string]any)
		rs, _ := ov["responses"].(map[string]any)
		code := strconv.Itoa(it.Status)
		resp, ok := rs[code]
		if !ok {
			resp, ok = rs[code[:1]+"XX"]
		}
		if !ok {
			resp, ok = rs["default"]
		}
		if !ok {
			r.Problems = append(r.Problems, fmt.Sprintf("status %d is not declared for %s", it.Status, r.Operation))
			out = append(out, r)
			continue
		}
		rm, _ := d.resolve(resp).(map[string]any)
		content, _ := rm["content"].(map[string]any)
		if it.ResponseBody != nil && len(content) > 0 {
			ct := it.ContentType
			if ct == "" {
				ct = "application/json"
			}
			if k := strings.Index(ct, ";"); k >= 0 {
				ct = strings.TrimSpace(ct[:k])
			}
			media, ok := content[ct].(map[string]any)
			if !ok {
				media, ok = content["application/json"].(map[string]any)
			}
			if !ok {
				r.Problems = append(r.Problems, fmt.Sprintf("content type %s is not declared", ct))
			} else if sch := d.resolve(media["schema"]); sch != nil {
				r.Problems = append(r.Problems, d.validate(sch, it.ResponseBody, "body", 0)...)
			}
		}
		if len(r.Problems) > 20 {
			r.Problems = append(r.Problems[:20], "more problems not shown")
		}
		r.Passed = len(r.Problems) == 0
		out = append(out, r)
	}
	return out
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if x == math.Trunc(x) {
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

func (d *Doc) validate(schema any, v any, at string, depth int) []string {
	if depth > 32 {
		return nil
	}
	s, ok := d.resolve(schema).(map[string]any)
	if !ok || len(s) == 0 {
		return nil
	}
	var probs []string
	if all := asList(s["allOf"]); len(all) > 0 {
		for _, sub := range all {
			probs = append(probs, d.validate(sub, v, at, depth+1)...)
		}
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		if alts := asList(s[key]); len(alts) > 0 {
			okAny := false
			for _, sub := range alts {
				if len(d.validate(sub, v, at, depth+1)) == 0 {
					okAny = true
					break
				}
			}
			if !okAny {
				probs = append(probs, fmt.Sprintf("%s matches none of the %s alternatives", at, key))
			}
		}
	}
	got := jsonType(v)
	types := []string{}
	switch t := s["type"].(type) {
	case string:
		types = append(types, t)
	case []any:
		for _, x := range t {
			types = append(types, fmt.Sprint(x))
		}
	}
	if n, _ := s["nullable"].(bool); n {
		types = append(types, "null")
	}
	if len(types) > 0 {
		okT := slices.Contains(types, got) || (got == "integer" && slices.Contains(types, "number"))
		if !okT {
			return append(probs, fmt.Sprintf("%s is %s, expected %s", at, got, strings.Join(types, " or ")))
		}
	}
	if enum := asList(s["enum"]); len(enum) > 0 {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(v) {
				found = true
			}
		}
		if !found {
			probs = append(probs, fmt.Sprintf("%s value %v is not one of the allowed values", at, v))
		}
	}
	switch x := v.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		for _, req := range asList(s["required"]) {
			if _, ok := x[fmt.Sprint(req)]; !ok {
				probs = append(probs, fmt.Sprintf("%s.%v is required but missing", at, req))
			}
		}
		for k, pv := range x {
			if ps, ok := props[k]; ok {
				probs = append(probs, d.validate(ps, pv, at+"."+k, depth+1)...)
			} else if ap, ok := s["additionalProperties"].(bool); ok && !ap {
				probs = append(probs, fmt.Sprintf("%s.%s is not allowed", at, k))
			}
		}
	case []any:
		if items := s["items"]; items != nil {
			for i, e := range x {
				if i >= 200 {
					break
				}
				probs = append(probs, d.validate(items, e, fmt.Sprintf("%s[%d]", at, i), depth+1)...)
			}
		}
	}
	return probs
}
