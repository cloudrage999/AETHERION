package intent

// Natural-language front end (CAP-AIF-011). Sentences become a structured intent through
// fixed patterns, not a model: the same text always gives the same document, every clause is
// reported as understood (with the step it became) or not understood, and names are resolved
// against the organisation's connections. Parsing never runs anything; the person reviews the
// document, then compiles and executes it like any other intent.

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Clause is one understood piece of the text.
type Clause struct {
	Text  string   `json:"text"`
	Steps []string `json:"steps"`
}

// Unrecognised is a piece of the text that became nothing, with why.
type Unrecognised struct {
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// Parsed is the result of parsing.
type Parsed struct {
	Document     Document       `json:"document"`
	Understood   []Clause       `json:"understood"`
	Unrecognised []Unrecognised `json:"unrecognised"`
	Method       string         `json:"method"` // rules
	Note         string         `json:"note"`
}

const (
	word = `([a-z0-9][a-z0-9_.-]*)`
)

var (
	splitRe = regexp.MustCompile(`(?i)\s*(?:\.\s+|\.$|[;\n]+\s*|,?\s+(?:and\s+)?then\s+)`)
	thenRe  = regexp.MustCompile(`(?i)^(?:and\s+)?then\s+`)
	envRe   = regexp.MustCompile(`(?i)\b(?:create|install|set up|spin up|provision)\s+(?:an?\s+)?([a-z]+)\s+environment\s+(?:named|called)\s+` + word +
		`\s+(?:from|using)\s+(?:the\s+)?blueprint\s+` + word + `(?:\s+version\s+([0-9][0-9a-z.+-]*))?`)
	ttlRe    = regexp.MustCompile(`(?i)\bfor\s+(\d{1,4})\s+(hours?|days?)\b`)
	bindRe   = regexp.MustCompile(`(?i)\bbind(?:ing)?\s+` + word + `\s+to\s+(?:connection\s+)?` + word)
	inputRe  = regexp.MustCompile(`(?i)\binput\s+([a-z][a-z0-9_]*)\s*=\s*("[^"]*"|\S+)`)
	budgetRe = regexp.MustCompile(`(?i)\b(?:a\s+)?(?:monthly\s+)?budget\s+of\s+(\d+(?:\.\d+)?)\s*([a-z]{3})\b(\s+(?:enforced|hard|enforcing|that blocks))?(?:\s+on\s+` + word + `)?`)
	schemaRe = regexp.MustCompile(`(?i)\bcreate\s+(?:a\s+)?schema\s+` + word + `\s+in\s+(?:the\s+)?database\s+` + word + `\s+on\s+(?:connection\s+)?` + word)
	opRe     = regexp.MustCompile(`(?i)\brun\s+([a-z0-9_]+\.[a-z0-9_]+)\s+on\s+(?:connection\s+)?` + word + `(?:\s+with\s+(.+))?$`)
	kvRe     = regexp.MustCompile(`([a-z][a-z0-9_]*)\s*=\s*("[^"]*"|[^\s,]+)`)
	envKinds = map[string]bool{"development": true, "test": true, "preview": true, "staging": true, "production": true, "sandbox": true, "ephemeral": true}
)

func unquote(s string) string { return strings.Trim(s, `"`) }

// scalar turns "3" into a number and "true" into a bool; everything else stays a string.
func scalar(s string) any {
	s = unquote(s)
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return n
	}
	if b, err := strconv.ParseBool(s); err == nil {
		return b
	}
	return s
}

// Parse turns sentences into a structured intent.
func (s *Service) Parse(ctx context.Context, tx pgx.Tx, name, text string) (*Parsed, error) {
	if len(text) > 8000 {
		return nil, bad("text is limited to 8000 characters")
	}
	if strings.TrimSpace(text) == "" {
		return nil, bad("text is empty")
	}
	if name == "" {
		name = "intent"
	}
	if !nameRe.MatchString(name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	conns, err := s.Discovery.List(ctx, tx)
	if err != nil {
		return nil, err
	}
	byName := map[string]string{}
	for _, c := range conns {
		byName[strings.ToLower(c.Name)] = c.ID
	}
	out := &Parsed{Document: Document{Name: name, Steps: []Step{}}, Understood: []Clause{}, Unrecognised: []Unrecognised{}, Method: "rules",
		Note: "Parsed by fixed patterns; review the document, then compile and execute it. Parsing runs nothing."}
	envSteps := map[string]string{} // environment name -> step id
	lastEnv := ""
	counter := map[string]int{}
	nextID := func(kind string) string {
		counter[kind]++
		if counter[kind] == 1 {
			return kind
		}
		return fmt.Sprintf("%s_%d", kind, counter[kind])
	}
	add := func(st Step) {
		if n := len(out.Document.Steps); n > 0 {
			st.After = []string{out.Document.Steps[n-1].ID}
		}
		out.Document.Steps = append(out.Document.Steps, st)
	}
	conn := func(n string) (string, bool) {
		id, ok := byName[strings.ToLower(n)]
		return id, ok
	}
	for _, raw := range splitRe.Split(text, -1) {
		cl := thenRe.ReplaceAllString(strings.TrimSpace(raw), "")
		if cl == "" {
			continue
		}
		var made []string
		var problems []string
		if m := envRe.FindStringSubmatch(cl); m != nil {
			typ := strings.ToLower(m[1])
			if !envKinds[typ] {
				problems = append(problems, fmt.Sprintf("%q is not an environment type", m[1]))
			} else {
				w := map[string]any{"name": strings.ToLower(m[2]), "type": typ, "blueprint": strings.ToLower(m[3])}
				if m[4] != "" {
					w["blueprint_version"] = m[4]
				}
				if t := ttlRe.FindStringSubmatch(cl); t != nil {
					n, _ := strconv.Atoi(t[1])
					if strings.HasPrefix(strings.ToLower(t[2]), "day") {
						n *= 24
					}
					w["ttl_hours"] = n
				}
				binds := map[string]any{}
				for _, b := range bindRe.FindAllStringSubmatch(cl, -1) {
					if id, ok := conn(b[2]); ok {
						binds[strings.ToLower(b[1])] = id
					} else {
						problems = append(problems, fmt.Sprintf("no connection is named %s", b[2]))
					}
				}
				w["bindings"] = binds
				inputs := map[string]any{}
				for _, in := range inputRe.FindAllStringSubmatch(cl, -1) {
					inputs[in[1]] = scalar(in[2])
				}
				if len(inputs) > 0 {
					w["inputs"] = inputs
				}
				id := nextID("env")
				add(Step{ID: id, Kind: KindEnvironment, With: w})
				envSteps[w["name"].(string)] = id
				lastEnv = id
				made = append(made, id)
			}
		}
		if m := budgetRe.FindStringSubmatch(cl); m != nil {
			amt, _ := strconv.ParseFloat(m[1], 64)
			target := lastEnv
			if m[4] != "" {
				target = envSteps[strings.ToLower(m[4])]
			}
			if target == "" {
				problems = append(problems, "a budget needs an environment created earlier in the text")
			} else {
				id := nextID("budget")
				add(Step{ID: id, Kind: KindBudget, With: map[string]any{"environment": "${" + target + ".id}", "amount": amt,
					"currency": strings.ToUpper(m[2]), "enforce": m[3] != ""}})
				made = append(made, id)
			}
		}
		if m := schemaRe.FindStringSubmatch(cl); m != nil {
			if id, ok := conn(m[3]); ok {
				st := nextID("change")
				add(Step{ID: st, Kind: KindChange, With: map[string]any{"connection_id": id, "operation": "postgres.create_schema",
					"params": map[string]any{"database": m[2], "schema": strings.ToLower(m[1])}}})
				made = append(made, st)
			} else {
				problems = append(problems, fmt.Sprintf("no connection is named %s", m[3]))
			}
		} else if m := opRe.FindStringSubmatch(cl); m != nil {
			if id, ok := conn(m[2]); ok {
				params := map[string]any{}
				for _, kv := range kvRe.FindAllStringSubmatch(m[3], -1) {
					params[kv[1]] = scalar(kv[2])
				}
				st := nextID("change")
				add(Step{ID: st, Kind: KindChange, With: map[string]any{"connection_id": id, "operation": strings.ToLower(m[1]), "params": params}})
				made = append(made, st)
			} else {
				problems = append(problems, fmt.Sprintf("no connection is named %s", m[2]))
			}
		}
		switch {
		case len(made) == 0 && len(problems) == 0:
			out.Unrecognised = append(out.Unrecognised, Unrecognised{Text: cl, Reason: "matches no known pattern (environment, budget, schema, run <operation> on <connection>)"})
		case len(problems) > 0:
			out.Unrecognised = append(out.Unrecognised, Unrecognised{Text: cl, Reason: strings.Join(problems, "; ")})
			if len(made) > 0 {
				out.Understood = append(out.Understood, Clause{Text: cl, Steps: made})
			}
		default:
			out.Understood = append(out.Understood, Clause{Text: cl, Steps: made})
		}
	}
	return out, nil
}
