package inventory

import (
	"fmt"
	"sort"
)

// TypeSpec describes an entity type with a JSON Schema for its attributes (CAP-RES-007).
type TypeSpec struct {
	Type        string         `json:"type"`
	Title       string         `json:"title"`
	Category    string         `json:"category"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

func obj(props map[string]string, required ...string) map[string]any {
	p := map[string]any{}
	for k, t := range props {
		p[k] = map[string]any{"type": t}
	}
	s := map[string]any{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": p, "additionalProperties": true}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var registry = map[string]TypeSpec{}

func reg(t, title, cat, desc string, schema map[string]any) {
	registry[t] = TypeSpec{Type: t, Title: title, Category: cat, Description: desc, Schema: schema}
}

func init() {
	reg("postgres.server", "PostgreSQL server", "data", "A PostgreSQL instance.", obj(map[string]string{"version": "string", "version_num": "integer", "host": "string", "port": "integer", "simulated": "boolean"}))
	reg("postgres.database", "PostgreSQL database", "data", "A database inside a server.", obj(map[string]string{"owner": "string", "encoding": "string"}))
	reg("postgres.schema", "PostgreSQL schema", "data", "A namespace inside a database.", obj(map[string]string{"owner": "string"}))
	reg("postgres.table", "PostgreSQL table", "data", "A table, possibly partitioned.", obj(map[string]string{"schema": "string", "partitioned": "boolean", "row_level_security": "boolean"}, "schema"))
	reg("postgres.view", "PostgreSQL view", "data", "A view.", obj(map[string]string{"schema": "string"}, "schema"))
	reg("postgres.materialized_view", "PostgreSQL materialized view", "data", "A materialized view.", obj(map[string]string{"schema": "string"}, "schema"))
	reg("postgres.index", "PostgreSQL index", "data", "An index.", obj(map[string]string{"schema": "string"}))
	reg("postgres.role", "PostgreSQL role", "identity", "A login or group role.", obj(map[string]string{"superuser": "boolean", "login": "boolean", "createdb": "boolean", "replication": "boolean"}))
	reg("postgres.extension", "PostgreSQL extension", "data", "An installed extension.", obj(map[string]string{"version": "string"}))
	reg("k8s.cluster", "Kubernetes cluster", "compute", "A Kubernetes cluster.", obj(map[string]string{"distribution": "string", "version": "string", "simulated": "boolean"}))
	reg("k8s.namespace", "Kubernetes namespace", "compute", "A namespace in a cluster.", obj(map[string]string{"simulated": "boolean"}))
	reg("k8s.deployment", "Kubernetes deployment", "compute", "A deployment of a workload.", obj(map[string]string{"simulated": "boolean"}))
	reg("host", "Host", "compute", "A physical or virtual machine.", obj(map[string]string{"cpu": "integer", "memory_gb": "integer", "simulated": "boolean"}))
	reg("cache", "Cache", "data", "An in-memory cache or key-value store.", obj(map[string]string{"simulated": "boolean"}))
	reg("topic", "Message topic", "messaging", "A topic or queue on a broker.", obj(map[string]string{"simulated": "boolean"}))
}

// Types lists the registered entity types, sorted.
func Types() []TypeSpec {
	out := make([]TypeSpec, 0, len(registry))
	for _, t := range registry {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

func jsonType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case int, int32, int64, uint, uint32, uint64:
		return "integer"
	case float32, float64:
		f := fmt.Sprint(v)
		for _, c := range f {
			if c == '.' || c == 'e' {
				return "number"
			}
		}
		return "integer"
	case map[string]any:
		return "object"
	case []any, []string:
		return "array"
	case nil:
		return "null"
	}
	return "unknown"
}

// ValidateAttrs checks attributes against the registered schema. It returns ok=false for an
// unregistered type, and a list of problems for registered ones.
func ValidateAttrs(typ string, attrs map[string]any) (bool, []string) {
	t, ok := registry[typ]
	if !ok {
		return false, nil
	}
	var problems []string
	props, _ := t.Schema["properties"].(map[string]any)
	if req, ok := t.Schema["required"].([]string); ok {
		for _, r := range req {
			if _, ok := attrs[r]; !ok {
				problems = append(problems, fmt.Sprintf("%s: missing required attribute %s", typ, r))
			}
		}
	}
	for k, v := range attrs {
		p, ok := props[k].(map[string]any)
		if !ok {
			continue
		}
		want := p["type"].(string)
		got := jsonType(v)
		if got != want && !(want == "number" && got == "integer") {
			problems = append(problems, fmt.Sprintf("%s: attribute %s is %s, schema says %s", typ, k, got, want))
		}
	}
	sort.Strings(problems)
	return true, problems
}
