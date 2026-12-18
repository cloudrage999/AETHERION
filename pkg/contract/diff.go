package contract

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Change is one difference between two contract versions.
type Change struct {
	Operation string `json:"operation"` // "GET /users/{}"
	Location  string `json:"location"`  // request.body.name, response.200.items[].id, param.query.limit
	Kind      string `json:"kind"`
	Breaking  bool   `json:"breaking"`
	Detail    string `json:"detail"`
}

// Report is the comparison of a new contract with the previous one.
type Report struct {
	Breaking    []Change `json:"breaking"`
	NonBreaking []Change `json:"non_breaking"`
	Compatible  bool     `json:"compatible"`
	Operations  int      `json:"operations"`
	Added       int      `json:"operations_added"`
	Removed     int      `json:"operations_removed"`
}

// Diff reports how new differs from old for consumers written against old: anything an old
// client sends must still be accepted, and anything it reads must still be returned.
func Diff(old, new *Spec) *Report {
	r := &Report{Breaking: []Change{}, NonBreaking: []Change{}, Operations: len(new.Operations)}
	add := func(op, loc, kind string, breaking bool, f string, a ...any) {
		c := Change{Operation: op, Location: loc, Kind: kind, Breaking: breaking, Detail: fmt.Sprintf(f, a...)}
		if breaking {
			r.Breaking = append(r.Breaking, c)
		} else {
			r.NonBreaking = append(r.NonBreaking, c)
		}
	}
	keys := make([]string, 0, len(old.Operations))
	for k := range old.Operations {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		o := old.Operations[k]
		n, ok := new.Operations[k]
		if !ok {
			r.Removed++
			add(k, "", "operation_removed", true, "the operation was removed")
			continue
		}
		// Parameters: an old client does not send new required ones.
		for _, np := range n.Params {
			i := slices.IndexFunc(o.Params, func(p Param) bool { return p.Name == np.Name && p.In == np.In })
			loc := "param." + np.In + "." + np.Name
			switch {
			case i < 0 && np.Required:
				add(k, loc, "required_param_added", true, "a new required %s parameter", np.In)
			case i < 0:
				add(k, loc, "param_added", false, "a new optional %s parameter", np.In)
			case np.Required && !o.Params[i].Required:
				add(k, loc, "param_became_required", true, "the parameter became required")
			case o.Params[i].Type != "" && np.Type != "" && o.Params[i].Type != np.Type && !widens(o.Params[i].Type, np.Type):
				add(k, loc, "param_type_changed", true, "type changed from %s to %s", o.Params[i].Type, np.Type)
			}
		}
		for _, op := range o.Params {
			if !slices.ContainsFunc(n.Params, func(p Param) bool { return p.Name == op.Name && p.In == op.In }) {
				add(k, "param."+op.In+"."+op.Name, "param_removed", op.In == "path", "the parameter was removed")
			}
		}
		// Request body: what old clients send must still validate.
		if n.BodyRequired && !o.BodyRequired && o.Body == nil {
			add(k, "request.body", "body_became_required", true, "a request body is now required")
		}
		if o.Body != nil && n.Body != nil {
			compareRequest(k, "request.body", o.Body, n.Body, add, 0)
		}
		// Responses: what old clients read must still be there.
		for code, os := range o.Responses {
			if !strings.HasPrefix(code, "2") {
				continue
			}
			ns, ok := n.Responses[code]
			if !ok {
				if anySuccess(n.Responses) == "" {
					add(k, "response."+code, "success_response_removed", true, "the %s response is no longer documented and no other success response is", code)
				} else {
					add(k, "response."+code, "success_status_changed", true, "the %s response is no longer documented (now %s)", code, anySuccess(n.Responses))
				}
				continue
			}
			if os != nil && ns != nil {
				compareResponse(k, "response."+code, os, ns, add, 0)
			} else if os != nil && ns == nil {
				add(k, "response."+code, "response_body_removed", true, "the response no longer has a JSON body")
			}
		}
	}
	for k := range new.Operations {
		if _, ok := old.Operations[k]; !ok {
			r.Added++
			add(k, "", "operation_added", false, "a new operation")
		}
	}
	sort.SliceStable(r.NonBreaking, func(i, j int) bool { return r.NonBreaking[i].Operation < r.NonBreaking[j].Operation })
	r.Compatible = len(r.Breaking) == 0
	return r
}

func anySuccess(m map[string]*Schema) string {
	codes := []string{}
	for c := range m {
		if strings.HasPrefix(c, "2") {
			codes = append(codes, c)
		}
	}
	sort.Strings(codes)
	return strings.Join(codes, ",")
}

// widens reports whether a value of type from is always a valid to.
func widens(from, to string) bool { return from == "integer" && to == "number" }

type addFn func(op, loc, kind string, breaking bool, f string, a ...any)

func compareRequest(op, loc string, o, n *Schema, add addFn, depth int) {
	if depth > 8 {
		return
	}
	if o.Type != "" && n.Type != "" && o.Type != n.Type && !widens(o.Type, n.Type) {
		add(op, loc, "request_type_changed", true, "type changed from %s to %s", o.Type, n.Type)
		return
	}
	for _, e := range o.Enum {
		if len(n.Enum) > 0 && !slices.Contains(n.Enum, e) {
			add(op, loc, "request_enum_value_removed", true, "value %q is no longer accepted", e)
		}
	}
	for _, req := range n.Required {
		if !slices.Contains(o.Required, req) {
			add(op, loc+"."+req, "required_property_added", true, "a new required request property")
		}
	}
	for name, np := range n.Properties {
		if op2, ok := o.Properties[name]; ok && op2 != nil && np != nil {
			compareRequest(op, loc+"."+name, op2, np, add, depth+1)
		}
	}
	if o.Items != nil && n.Items != nil {
		compareRequest(op, loc+"[]", o.Items, n.Items, add, depth+1)
	}
}

func compareResponse(op, loc string, o, n *Schema, add addFn, depth int) {
	if depth > 8 {
		return
	}
	if o.Type != "" && n.Type != "" && o.Type != n.Type {
		add(op, loc, "response_type_changed", true, "type changed from %s to %s", o.Type, n.Type)
		return
	}
	if n.Nullable && !o.Nullable {
		add(op, loc, "response_became_nullable", true, "the value may now be null")
	}
	for _, e := range n.Enum {
		if len(o.Enum) > 0 && !slices.Contains(o.Enum, e) {
			add(op, loc, "response_enum_value_added", false, "new value %q may be returned; strict clients may reject it", e)
		}
	}
	names := make([]string, 0, len(o.Properties))
	for name := range o.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		np, ok := n.Properties[name]
		if !ok {
			if !n.Additional {
				add(op, loc+"."+name, "response_property_removed", true, "the property is no longer returned")
			}
			continue
		}
		if slices.Contains(o.Required, name) && !slices.Contains(n.Required, name) {
			add(op, loc+"."+name, "response_property_optional", true, "the property is no longer always returned")
		}
		if op2 := o.Properties[name]; op2 != nil && np != nil {
			compareResponse(op, loc+"."+name, op2, np, add, depth+1)
		}
	}
	for name := range n.Properties {
		if _, ok := o.Properties[name]; !ok {
			add(op, loc+"."+name, "response_property_added", false, "a new property")
		}
	}
	if o.Items != nil && n.Items != nil {
		compareResponse(op, loc+"[]", o.Items, n.Items, add, depth+1)
	}
}
