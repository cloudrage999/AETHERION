// Package blueprint implements versioned, signed environment blueprints (CAP-ENV-001..006).
//
// A blueprint is a declarative package: identity + semver, typed inputs, constraints, named
// connection bindings and a resource graph. Every resource is a change operation that a
// provider declares, so installing a blueprint never bypasses the change pipeline: each
// resource becomes an ordinary change request with policy, approvals and independent
// verification. This file holds the pure parts (parsing, validation, templating, ordering,
// digest); persistence and signing live in service.go and signing.go.
package blueprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/pkg/provider"
)

// APIVersion is the only accepted spec version.
const APIVersion = "aetherion.io/v1"

// Limits keep specs bounded.
const (
	MaxResources = 50
	MaxInputs    = 40
	MaxSpecBytes = 64 << 10
)

// Spec is a blueprint package specification.
type Spec struct {
	APIVersion  string      `json:"apiVersion" yaml:"apiVersion"`
	Kind        string      `json:"kind" yaml:"kind"`
	Metadata    Metadata    `json:"metadata" yaml:"metadata"`
	Inputs      []Input     `json:"inputs,omitempty" yaml:"inputs,omitempty"`
	Constraints Constraints `json:"constraints" yaml:"constraints"`
	Bindings    []Binding   `json:"bindings" yaml:"bindings"`
	Resources   []Resource  `json:"resources" yaml:"resources"`
}

// Metadata identifies the package.
type Metadata struct {
	Name        string   `json:"name" yaml:"name"`
	Version     string   `json:"version" yaml:"version"`
	Title       string   `json:"title,omitempty" yaml:"title,omitempty"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Owner       string   `json:"owner,omitempty" yaml:"owner,omitempty"`
	Tags        []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// Input is a typed install-time parameter.
type Input struct {
	Name        string   `json:"name" yaml:"name"`
	Type        string   `json:"type" yaml:"type"` // string | int | bool | string_list
	Required    bool     `json:"required,omitempty" yaml:"required,omitempty"`
	Default     any      `json:"default,omitempty" yaml:"default,omitempty"`
	Enum        []string `json:"enum,omitempty" yaml:"enum,omitempty"`
	Pattern     string   `json:"pattern,omitempty" yaml:"pattern,omitempty"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
}

// Constraints restrict where and how long a blueprint may be installed.
type Constraints struct {
	EnvironmentTypes []string `json:"environment_types,omitempty" yaml:"environment_types,omitempty"`
	MaxTTLHours      int      `json:"max_ttl_hours,omitempty" yaml:"max_ttl_hours,omitempty"`
	RequireTTL       bool     `json:"require_ttl,omitempty" yaml:"require_ttl,omitempty"`
}

// Binding is a named slot that the installer fills with a connection of the given provider.
type Binding struct {
	Name        string `json:"name" yaml:"name"`
	Provider    string `json:"provider" yaml:"provider"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// Step is one provider operation with templated params.
type Step struct {
	Operation string         `json:"operation" yaml:"operation"`
	Params    map[string]any `json:"params,omitempty" yaml:"params,omitempty"`
}

// Resource is a node of the blueprint graph.
type Resource struct {
	ID        string         `json:"id" yaml:"id"`
	Title     string         `json:"title,omitempty" yaml:"title,omitempty"`
	Binding   string         `json:"binding" yaml:"binding"`
	Operation string         `json:"operation" yaml:"operation"`
	Params    map[string]any `json:"params,omitempty" yaml:"params,omitempty"`
	DependsOn []string       `json:"depends_on,omitempty" yaml:"depends_on,omitempty"`
	Teardown  *Step          `json:"teardown,omitempty" yaml:"teardown,omitempty"`
	// Optional resources may be left out of an environment at install (CAP-ENV-007).
	Optional bool `json:"optional,omitempty" yaml:"optional,omitempty"`
}

// Describer returns a provider's capability declaration (the provider registry implements it).
type Describer interface {
	Describe(name string) (provider.Capabilities, bool)
}

// EnvironmentTypes are the supported environment types (CAP-ENV-010).
var EnvironmentTypes = []string{"development", "test", "staging", "production", "dr", "preview", "sandbox", "performance"}

var (
	nameRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	idRe       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	semverRe   = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$`)
	templateRe = regexp.MustCompile(`\$\{\s*([a-z]+)\.([a-zA-Z0-9_]+)\s*\}`)
	anyTmplRe  = regexp.MustCompile(`\$\{[^}]*\}`)
)

// envVars are the ${env.*} values available to templates.
var envVars = []string{"name", "type", "id", "short_id"}

// Parse decodes a spec from YAML or JSON (JSON is valid YAML). Unknown fields are rejected so
// typos never silently change behaviour.
func Parse(src []byte) (*Spec, error) {
	if len(src) > MaxSpecBytes {
		return nil, fmt.Errorf("spec exceeds %d bytes", MaxSpecBytes)
	}
	var s Spec
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse spec: %w", err)
	}
	normalize(&s)
	return &s, nil
}

// FromJSON decodes a spec from a JSON object (API requests).
func FromJSON(raw json.RawMessage) (*Spec, error) {
	if len(raw) > MaxSpecBytes {
		return nil, fmt.Errorf("spec exceeds %d bytes", MaxSpecBytes)
	}
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse spec: %w", err)
	}
	normalize(&s)
	return &s, nil
}

// normalize converts decoder-specific scalar types (json.Number, yaml ints) to int64/float64
// so validation and templating see one representation.
func normalize(s *Spec) {
	for i := range s.Inputs {
		s.Inputs[i].Default = normValue(s.Inputs[i].Default)
	}
	for i := range s.Resources {
		s.Resources[i].Params = normMap(s.Resources[i].Params)
		if s.Resources[i].Teardown != nil {
			s.Resources[i].Teardown.Params = normMap(s.Resources[i].Teardown.Params)
		}
	}
}

func normMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	for k, v := range m {
		m[k] = normValue(v)
	}
	return m
}

func normValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case int:
		return int64(x)
	case []any:
		for i := range x {
			x[i] = normValue(x[i])
		}
		return x
	case map[string]any:
		return normMap(x)
	}
	return v
}

// Problem is one validation finding, addressed by a JSON-pointer-like path.
type Problem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ValidationError carries every problem found.
type ValidationError struct{ Problems []Problem }

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Problems))
	for _, p := range e.Problems {
		parts = append(parts, p.Path+": "+p.Message)
	}
	return "invalid blueprint: " + strings.Join(parts, "; ")
}

// Validate checks the spec against the installed providers. It returns every problem at once.
func Validate(s *Spec, reg Describer) error {
	var ps []Problem
	add := func(path, f string, a ...any) { ps = append(ps, Problem{path, fmt.Sprintf(f, a...)}) }

	if s.APIVersion != APIVersion {
		add("apiVersion", "must be %q", APIVersion)
	}
	if s.Kind != "Blueprint" {
		add("kind", "must be \"Blueprint\"")
	}
	if !nameRe.MatchString(s.Metadata.Name) {
		add("metadata.name", "must match %s", nameRe)
	}
	if !semverRe.MatchString(s.Metadata.Version) {
		add("metadata.version", "must be a semantic version (MAJOR.MINOR.PATCH[-pre])")
	}
	if len(s.Metadata.Description) > 2000 {
		add("metadata.description", "too long")
	}

	inputs := map[string]Input{}
	if len(s.Inputs) > MaxInputs {
		add("inputs", "at most %d inputs", MaxInputs)
	}
	for i, in := range s.Inputs {
		p := fmt.Sprintf("inputs[%d]", i)
		if !idRe.MatchString(in.Name) {
			add(p+".name", "must match %s", idRe)
		}
		if _, dup := inputs[in.Name]; dup {
			add(p+".name", "duplicate input %q", in.Name)
		}
		inputs[in.Name] = in
		switch in.Type {
		case "string", "int", "bool", "string_list":
		default:
			add(p+".type", "must be one of string, int, bool, string_list")
			continue
		}
		if in.Pattern != "" {
			if in.Type != "string" {
				add(p+".pattern", "only string inputs may declare a pattern")
			} else if _, err := regexp.Compile(in.Pattern); err != nil {
				add(p+".pattern", "invalid regular expression")
			}
		}
		if len(in.Enum) > 0 && in.Type != "string" {
			add(p+".enum", "only string inputs may declare an enum")
		}
		if in.Default != nil {
			if _, err := coerce(in, in.Default); err != nil {
				add(p+".default", "%v", err)
			}
		}
	}

	for i, t := range s.Constraints.EnvironmentTypes {
		if !slices.Contains(EnvironmentTypes, t) {
			add(fmt.Sprintf("constraints.environment_types[%d]", i), "unknown environment type %q", t)
		}
	}
	if s.Constraints.MaxTTLHours < 0 || s.Constraints.MaxTTLHours > 24*365 {
		add("constraints.max_ttl_hours", "must be between 0 and 8760")
	}

	bindings := map[string]provider.Capabilities{}
	if len(s.Bindings) == 0 {
		add("bindings", "declare at least one binding")
	}
	for i, b := range s.Bindings {
		p := fmt.Sprintf("bindings[%d]", i)
		if !idRe.MatchString(b.Name) {
			add(p+".name", "must match %s", idRe)
		}
		if _, dup := bindings[b.Name]; dup {
			add(p+".name", "duplicate binding %q", b.Name)
		}
		caps, ok := reg.Describe(b.Provider)
		if !ok {
			add(p+".provider", "provider %q is not installed", b.Provider)
		}
		bindings[b.Name] = caps
	}

	if len(s.Resources) == 0 {
		add("resources", "declare at least one resource")
	}
	if len(s.Resources) > MaxResources {
		add("resources", "at most %d resources", MaxResources)
	}
	ids := map[string]bool{}
	for _, r := range s.Resources {
		ids[r.ID] = true
	}
	seen := map[string]bool{}
	for i, r := range s.Resources {
		p := fmt.Sprintf("resources[%d]", i)
		if !idRe.MatchString(r.ID) {
			add(p+".id", "must match %s", idRe)
		}
		if seen[r.ID] {
			add(p+".id", "duplicate resource %q", r.ID)
		}
		seen[r.ID] = true
		for j, d := range r.DependsOn {
			if !ids[d] {
				add(fmt.Sprintf("%s.depends_on[%d]", p, j), "unknown resource %q", d)
			} else if d == r.ID {
				add(fmt.Sprintf("%s.depends_on[%d]", p, j), "a resource cannot depend on itself")
			}
		}
		caps, ok := bindings[r.Binding]
		if !ok {
			add(p+".binding", "unknown binding %q", r.Binding)
			continue
		}
		if caps.Name == "" {
			continue // provider missing; already reported
		}
		checkStep(p, Step{Operation: r.Operation, Params: r.Params}, caps, inputs, add)
		if r.Teardown != nil {
			checkStep(p+".teardown", *r.Teardown, caps, inputs, add)
		}
	}
	if len(ps) == 0 {
		if _, err := Order(s); err != nil {
			add("resources", "%v", err)
		}
	}
	if len(ps) > 0 {
		return &ValidationError{Problems: ps}
	}
	return nil
}

func checkStep(p string, st Step, caps provider.Capabilities, inputs map[string]Input, add func(string, string, ...any)) {
	op, ok := caps.Operation(st.Operation)
	if !ok {
		add(p+".operation", "provider %s does not declare operation %q", caps.Name, st.Operation)
		return
	}
	if op.Support == provider.Unsupported {
		add(p+".operation", "operation %q is not supported by provider %s", st.Operation, caps.Name)
	}
	specs := map[string]provider.ParamSpec{}
	for _, ps := range op.Params {
		specs[ps.Name] = ps
	}
	for _, name := range sortedKeys(st.Params) {
		v := st.Params[name]
		ps, ok := specs[name]
		if !ok {
			add(p+".params."+name, "operation %s has no parameter %q", st.Operation, name)
			continue
		}
		if ps.Type == "secret" {
			add(p+".params."+name, "secret parameters cannot be set in blueprints; bind a connection instead")
			continue
		}
		if str, isStr := v.(string); isStr && anyTmplRe.MatchString(str) {
			for _, m := range anyTmplRe.FindAllString(str, -1) {
				sm := templateRe.FindStringSubmatch(m)
				if sm == nil || sm[0] != m {
					add(p+".params."+name, "malformed template %q (use ${inputs.NAME} or ${env.FIELD})", m)
					continue
				}
				switch sm[1] {
				case "inputs":
					if _, ok := inputs[sm[2]]; !ok {
						add(p+".params."+name, "template references unknown input %q", sm[2])
					}
				case "env":
					if !slices.Contains(envVars, sm[2]) {
						add(p+".params."+name, "template references unknown env field %q (have %s)", sm[2], strings.Join(envVars, ", "))
					}
				default:
					add(p+".params."+name, "unknown template namespace %q", sm[1])
				}
			}
			continue
		}
		if err := checkType(ps, v); err != nil {
			add(p+".params."+name, "%v", err)
		}
	}
	for _, ps := range op.Params {
		if _, set := st.Params[ps.Name]; !set && ps.Required && ps.Default == nil && ps.Type != "secret" {
			add(p+".params", "required parameter %q of %s is not set", ps.Name, st.Operation)
		}
	}
}

func checkType(ps provider.ParamSpec, v any) error {
	switch ps.Type {
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("must be a string")
		}
		if len(ps.Enum) > 0 && !slices.Contains(ps.Enum, s) {
			return fmt.Errorf("must be one of %s", strings.Join(ps.Enum, ", "))
		}
	case "int":
		switch x := v.(type) {
		case int64:
		case float64:
			if x != float64(int64(x)) {
				return fmt.Errorf("must be an integer")
			}
		default:
			return fmt.Errorf("must be an integer")
		}
	case "bool":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("must be a boolean")
		}
	case "string_list":
		l, ok := v.([]any)
		if !ok {
			return fmt.Errorf("must be a list of strings")
		}
		for _, e := range l {
			if _, ok := e.(string); !ok {
				return fmt.Errorf("must be a list of strings")
			}
		}
	}
	return nil
}

// Order returns resource IDs in a deterministic topological order (declaration order breaks
// ties). It fails on cycles.
func Order(s *Spec) ([]string, error) {
	indeg := map[string]int{}
	pos := map[string]int{}
	children := map[string][]string{}
	for i, r := range s.Resources {
		pos[r.ID] = i
		indeg[r.ID] += 0
		for _, d := range r.DependsOn {
			indeg[r.ID]++
			children[d] = append(children[d], r.ID)
		}
	}
	var ready []string
	for _, r := range s.Resources {
		if indeg[r.ID] == 0 {
			ready = append(ready, r.ID)
		}
	}
	var out []string
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool { return pos[ready[i]] < pos[ready[j]] })
		n := ready[0]
		ready = ready[1:]
		out = append(out, n)
		for _, c := range children[n] {
			indeg[c]--
			if indeg[c] == 0 {
				ready = append(ready, c)
			}
		}
	}
	if len(out) != len(s.Resources) {
		var cyc []string
		for _, r := range s.Resources {
			if indeg[r.ID] > 0 {
				cyc = append(cyc, r.ID)
			}
		}
		return nil, fmt.Errorf("dependency cycle among %s", strings.Join(cyc, ", "))
	}
	return out, nil
}

// Canonical returns the canonical JSON encoding of the spec (sorted keys, no insignificant
// whitespace). The digest and signature are computed over these bytes.
func Canonical(s *Spec) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic) // encoding/json sorts map keys
}

// Digest is "sha256:<hex>" of the canonical encoding.
func Digest(s *Spec) (string, []byte, error) {
	c, err := Canonical(s)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(sum[:]), c, nil
}

// Env is the environment context available to templates.
type Env struct {
	ID   string
	Name string
	Type string
}

// ResolveInputs applies defaults, coerces types and checks required/enum/pattern rules.
func ResolveInputs(s *Spec, given map[string]any) (map[string]any, error) {
	var ps []Problem
	out := map[string]any{}
	known := map[string]bool{}
	for _, in := range s.Inputs {
		known[in.Name] = true
		v, ok := given[in.Name]
		if !ok || v == nil {
			if in.Default != nil {
				v = in.Default
			} else if in.Required {
				ps = append(ps, Problem{"inputs." + in.Name, "required input is missing"})
				continue
			} else {
				continue
			}
		}
		cv, err := coerce(in, normValue(v))
		if err != nil {
			ps = append(ps, Problem{"inputs." + in.Name, err.Error()})
			continue
		}
		out[in.Name] = cv
	}
	for _, k := range sortedKeys(given) {
		if !known[k] {
			ps = append(ps, Problem{"inputs." + k, "blueprint declares no such input"})
		}
	}
	if len(ps) > 0 {
		return nil, &ValidationError{Problems: ps}
	}
	return out, nil
}

func coerce(in Input, v any) (any, error) {
	switch in.Type {
	case "string":
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("must be a string")
		}
		if len(s) > 256 {
			return nil, fmt.Errorf("at most 256 characters")
		}
		if len(in.Enum) > 0 && !slices.Contains(in.Enum, s) {
			return nil, fmt.Errorf("must be one of %s", strings.Join(in.Enum, ", "))
		}
		if in.Pattern != "" {
			re, err := regexp.Compile(in.Pattern)
			if err != nil || !re.MatchString(s) {
				return nil, fmt.Errorf("must match %s", in.Pattern)
			}
		}
		return s, nil
	case "int":
		switch x := v.(type) {
		case int64:
			return x, nil
		case float64:
			if x == float64(int64(x)) {
				return int64(x), nil
			}
		case string:
			if i, err := strconv.ParseInt(x, 10, 64); err == nil {
				return i, nil
			}
		}
		return nil, fmt.Errorf("must be an integer")
	case "bool":
		switch x := v.(type) {
		case bool:
			return x, nil
		case string:
			if b, err := strconv.ParseBool(x); err == nil {
				return b, nil
			}
		}
		return nil, fmt.Errorf("must be a boolean")
	case "string_list":
		l, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("must be a list of strings")
		}
		for _, e := range l {
			if _, ok := e.(string); !ok {
				return nil, fmt.Errorf("must be a list of strings")
			}
		}
		return l, nil
	}
	return nil, fmt.Errorf("unknown type %q", in.Type)
}

// Render substitutes templates in params. A value that is exactly one placeholder keeps the
// input's type (so ${inputs.replicas} stays an integer); placeholders inside longer strings are
// interpolated as text.
func Render(params map[string]any, inputs map[string]any, env Env) (map[string]any, error) {
	out := make(map[string]any, len(params))
	for k, v := range params {
		rv, err := renderValue(v, inputs, env)
		if err != nil {
			return nil, fmt.Errorf("param %s: %w", k, err)
		}
		if rv != nil {
			out[k] = rv
		}
	}
	return out, nil
}

func renderValue(v any, inputs map[string]any, env Env) (any, error) {
	switch x := v.(type) {
	case string:
		lookup := func(ns, key string) (any, bool, error) {
			switch ns {
			case "inputs":
				val, ok := inputs[key]
				return val, ok, nil
			case "env":
				switch key {
				case "name":
					return env.Name, true, nil
				case "type":
					return env.Type, true, nil
				case "id":
					return env.ID, true, nil
				case "short_id":
					id := strings.ReplaceAll(env.ID, "-", "")
					if len(id) > 8 {
						id = id[len(id)-8:]
					}
					return id, true, nil
				}
			}
			return nil, false, fmt.Errorf("unknown reference %s.%s", ns, key)
		}
		if m := templateRe.FindStringSubmatch(x); m != nil && m[0] == strings.TrimSpace(x) {
			val, ok, err := lookup(m[1], m[2])
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, nil // optional input left unset: omit the param
			}
			return val, nil
		}
		var rerr error
		s := templateRe.ReplaceAllStringFunc(x, func(m string) string {
			sm := templateRe.FindStringSubmatch(m)
			val, ok, err := lookup(sm[1], sm[2])
			if err != nil {
				rerr = err
				return ""
			}
			if !ok {
				rerr = fmt.Errorf("input %s is not set", sm[2])
				return ""
			}
			return fmt.Sprint(val)
		})
		return s, rerr
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			rv, err := renderValue(e, inputs, env)
			if err != nil {
				return nil, err
			}
			out = append(out, rv)
		}
		return out, nil
	}
	return v, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// CheckRendered validates fully rendered params against the operation's declared schema.
func CheckRendered(caps provider.Capabilities, operation string, params map[string]any) error {
	op, ok := caps.Operation(operation)
	if !ok {
		return fmt.Errorf("provider %s does not declare operation %q", caps.Name, operation)
	}
	for _, ps := range op.Params {
		v, set := params[ps.Name]
		if !set {
			if ps.Required && ps.Default == nil && ps.Type != "secret" {
				return fmt.Errorf("required parameter %q is not set", ps.Name)
			}
			continue
		}
		if err := checkType(ps, v); err != nil {
			return fmt.Errorf("parameter %q %v", ps.Name, err)
		}
	}
	return nil
}

// Select returns a copy of the spec without the excluded resources (CAP-ENV-007). Only optional
// resources can be excluded, and no remaining resource may depend on an excluded one.
func Select(s *Spec, exclude []string) (*Spec, error) {
	if len(exclude) == 0 {
		return s, nil
	}
	byID := map[string]Resource{}
	for _, r := range s.Resources {
		byID[r.ID] = r
	}
	out := map[string]bool{}
	for _, id := range exclude {
		r, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("exclude: blueprint has no resource %q", id)
		}
		if !r.Optional {
			return nil, fmt.Errorf("exclude: resource %q is not optional", id)
		}
		out[id] = true
	}
	cp := *s
	cp.Resources = nil
	for _, r := range s.Resources {
		if out[r.ID] {
			continue
		}
		for _, d := range r.DependsOn {
			if out[d] {
				return nil, fmt.Errorf("exclude: resource %q depends on excluded %q; exclude it too or keep %q", r.ID, d, d)
			}
		}
		cp.Resources = append(cp.Resources, r)
	}
	if len(cp.Resources) == 0 {
		return nil, fmt.Errorf("exclude: at least one resource must remain")
	}
	return &cp, nil
}
