// Package openfga is the first-party OpenFGA provider (CAP-INT-006). It discovers stores and
// their authorization models, and manages stores, models and relationship tuples with
// verification. Models are immutable in OpenFGA: writing one creates a new latest version,
// and the previous version's id is kept in the plan so it can be restored.
package openfga

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "openfga"

// MaxTuples bounds one write; OpenFGA itself accepts at most 100 changes per request.
const MaxTuples = 100

// Provider implements provider.Provider for OpenFGA.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	storeNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)
	userRe      = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}:[^\s#]{1,256}(#[a-z][a-z0-9_]{0,63})?$`)
	objectRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}:[^\s#]{1,256}$`)
	relationRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	c.Bearer = cn.Secret
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	st := provider.ParamSpec{Name: "store", Type: "string", Required: true, Description: "Store name"}
	return provider.Capabilities{
		Name: Name, DisplayName: "OpenFGA", Category: "security", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"OpenFGA 1.23"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "HTTP API base URL"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "A pre-shared key or OIDC access token for the OpenFGA API, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "openfga.create_store", Title: "Create store", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a store with a unique name; an existing store with that name makes the plan a noop.", Rollback: "delete the store in OpenFGA (not automated)",
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}}},
			{Name: "openfga.write_model", Title: "Write authorization model", Support: provider.Supported, BaseRisk: "high", Idempotent: true, PlanExact: true,
				Description: "Writes a new authorization model (JSON, schema 1.1) as the store's latest. The plan lists added and removed types and relations; removing them can revoke access. Verified by reading the latest model back.",
				Rollback:    "write the previous model again (its id and types are in the plan)",
				Params:      []provider.ParamSpec{st, {Name: "model", Type: "object", Required: true, Description: "Authorization model JSON: schema_version, type_definitions, conditions"}}},
			{Name: "openfga.write_tuples", Title: "Write relationship tuples", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Adds and removes relationship tuples (user, relation, object) in one transaction. Tuples that already exist (or are already absent) are left out of the plan. Verified by reading every tuple back.",
				Rollback:    "the same operation with writes and deletes swapped",
				Undo:        []provider.Undo{{Operation: "openfga.write_tuples", Params: map[string]any{"store": "$param:store", "writes": "$?param:deletes", "deletes": "$?param:writes"}, When: map[string]any{"$fact:already_present": 0, "$fact:already_absent": 0}}},
				Params: []provider.ParamSpec{st, {Name: "writes", Type: "array", Description: "[{user, relation, object}]"},
					{Name: "deletes", Type: "array", Description: "[{user, relation, object}]"}}},
		},
		Limitations: []string{"Conditional tuples (with a condition context) are not written.", "Stores are never deleted by AETHERION.",
			"Discovery counts tuples only up to 1,000 per store.", "The DSL form of models is not parsed; give models as JSON."},
		CatalogIDs: []string{"CAP-INT-006"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health lists stores, which needs valid credentials.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", "/stores?page_size=1", nil, nil)
	if err == nil && code == 404 {
		return provider.Permanent("not an OpenFGA API", nil)
	}
	return err
}

type store struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type typeDef struct {
	Type      string         `json:"type"`
	Relations map[string]any `json:"relations,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type model struct {
	ID              string         `json:"id,omitempty"`
	SchemaVersion   string         `json:"schema_version"`
	TypeDefinitions []typeDef      `json:"type_definitions"`
	Conditions      map[string]any `json:"conditions,omitempty"`
}

// Tuple is one relationship.
type Tuple struct {
	User     string `json:"user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

func (t Tuple) String() string { return t.Object + "#" + t.Relation + "@" + t.User }

func stores(ctx context.Context, c *restclient.Client) ([]store, error) {
	var out []store
	token := ""
	for i := 0; i < 200; i++ {
		var page struct {
			Stores []store `json:"stores"`
			Token  string  `json:"continuation_token"`
		}
		q := "/stores?page_size=100"
		if token != "" {
			q += "&continuation_token=" + url.QueryEscape(token)
		}
		if _, err := c.Do(ctx, "GET", q, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Stores...)
		if page.Token == "" {
			return out, nil
		}
		token = page.Token
	}
	return nil, provider.Business("more than 20000 stores; a partial list would make the rest look deleted")
}

func storeByName(ctx context.Context, c *restclient.Client, name string) (*store, error) {
	all, err := stores(ctx, c)
	if err != nil {
		return nil, err
	}
	var found *store
	for i, s := range all {
		if s.Name == name {
			if found != nil {
				return nil, provider.Business("more than one store is named %s; AETHERION needs unique store names", name)
			}
			found = &all[i]
		}
	}
	return found, nil
}

func needStore(ctx context.Context, c *restclient.Client, r provider.ChangeRequest) (*store, error) {
	name := provider.StringParam(r.Params, "store")
	if !storeNameRe.MatchString(name) {
		return nil, provider.Business("store must be a store name")
	}
	s, err := storeByName(ctx, c, name)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, provider.WithCode(provider.Business("store %s does not exist", name), provider.CodeNotFound)
	}
	return s, nil
}

func latestModel(ctx context.Context, c *restclient.Client, storeID string) (*model, error) {
	var out struct {
		Models []model `json:"authorization_models"`
	}
	if _, err := c.Do(ctx, "GET", "/stores/"+storeID+"/authorization-models?page_size=1", nil, &out); err != nil {
		return nil, err
	}
	if len(out.Models) == 0 {
		return nil, nil
	}
	return &out.Models[0], nil
}

// shape lists "type" and "type#relation" entries, the parts of a model that grant access.
func shape(m *model) []string {
	if m == nil {
		return nil
	}
	out := []string{}
	for _, t := range m.TypeDefinitions {
		out = append(out, t.Type)
		for r := range t.Relations {
			out = append(out, t.Type+"#"+r)
		}
	}
	sort.Strings(out)
	return out
}

// canonical renders a model's meaningful content for comparison. OpenFGA returns defaults
// that were never sent (empty strings, nulls, empty relation and condition maps) and ids;
// they are dropped so a model read back compares equal to the one written.
func canonical(m *model) string {
	if m == nil {
		return ""
	}
	c := model{SchemaVersion: m.SchemaVersion, TypeDefinitions: slices.Clone(m.TypeDefinitions), Conditions: m.Conditions}
	sort.Slice(c.TypeDefinitions, func(i, j int) bool { return c.TypeDefinitions[i].Type < c.TypeDefinitions[j].Type })
	b, _ := json.Marshal(c)
	var v any
	_ = json.Unmarshal(b, &v)
	b, _ = json.Marshal(normalize(v))
	return string(b)
}

func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			val = normalize(val)
			if val == nil || val == "" {
				continue
			}
			if mm, ok := val.(map[string]any); ok && len(mm) == 0 && (k == "relations" || k == "conditions" || k == "metadata") {
				continue
			}
			out[k] = val
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalize(e)
		}
		return out
	}
	return v
}

func parseModel(r provider.ChangeRequest) (*model, error) {
	raw, ok := r.Params["model"]
	if !ok {
		return nil, provider.Business("model is required")
	}
	b, _ := json.Marshal(raw)
	var m model
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, provider.Business("model must be an OpenFGA authorization model in JSON")
	}
	if m.SchemaVersion != "1.1" {
		return nil, provider.Business("model schema_version must be 1.1")
	}
	if len(m.TypeDefinitions) == 0 || len(m.TypeDefinitions) > 200 {
		return nil, provider.Business("model needs 1-200 type definitions")
	}
	seen := map[string]bool{}
	for _, t := range m.TypeDefinitions {
		if !relationRe.MatchString(t.Type) || seen[t.Type] {
			return nil, provider.Business("type %q is invalid or repeated", t.Type)
		}
		seen[t.Type] = true
	}
	m.ID = ""
	return &m, nil
}

func parseTuples(v any, field string) ([]Tuple, error) {
	if v == nil {
		return nil, nil
	}
	b, _ := json.Marshal(v)
	var ts []Tuple
	if err := json.Unmarshal(b, &ts); err != nil {
		return nil, provider.Business("%s must be a list of {user, relation, object}", field)
	}
	for _, t := range ts {
		if !userRe.MatchString(t.User) || !relationRe.MatchString(t.Relation) || !objectRe.MatchString(t.Object) {
			return nil, provider.Business("tuple %s is not of the form user=type:id[#relation], relation, object=type:id", t)
		}
	}
	return ts, nil
}

// exists reads one tuple.
func exists(ctx context.Context, c *restclient.Client, storeID string, t Tuple) (bool, error) {
	var out struct {
		Tuples []struct {
			Key Tuple `json:"key"`
		} `json:"tuples"`
	}
	if _, err := c.Do(ctx, "POST", "/stores/"+storeID+"/read", map[string]any{"tuple_key": t, "page_size": 1}, &out); err != nil {
		return false, err
	}
	for _, x := range out.Tuples {
		if x.Key == t {
			return true, nil
		}
	}
	return false, nil
}

// pending drops writes that already exist and deletes that are already absent.
func pending(ctx context.Context, c *restclient.Client, storeID string, writes, deletes []Tuple) ([]Tuple, []Tuple, error) {
	var w, d []Tuple
	for _, t := range writes {
		ok, err := exists(ctx, c, storeID, t)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			w = append(w, t)
		}
	}
	for _, t := range deletes {
		ok, err := exists(ctx, c, storeID, t)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			d = append(d, t)
		}
	}
	return w, d, nil
}

func tupleOps(r provider.ChangeRequest) ([]Tuple, []Tuple, error) {
	writes, err := parseTuples(r.Params["writes"], "writes")
	if err != nil {
		return nil, nil, err
	}
	deletes, err := parseTuples(r.Params["deletes"], "deletes")
	if err != nil {
		return nil, nil, err
	}
	if n := len(writes) + len(deletes); n == 0 || n > MaxTuples {
		return nil, nil, provider.Business("give 1-%d tuples to write or delete", MaxTuples)
	}
	for _, w := range writes {
		if slices.Contains(deletes, w) {
			return nil, nil, provider.Business("tuple %s is both written and deleted", w)
		}
	}
	return writes, deletes, nil
}

// Discover lists stores with their latest model and a bounded tuple count.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	all, err := stores(ctx, c)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "openfga://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "openfga.server", Name: u.Host, ProviderRef: root})
	for _, s := range all {
		ref := root + "/store/" + s.ID
		m, err := latestModel(ctx, c, s.ID)
		if err != nil {
			return nil, err
		}
		n, truncated := 0, false
		token := ""
		for page := 0; page < 10; page++ {
			var out struct {
				Tuples []any  `json:"tuples"`
				Token  string `json:"continuation_token"`
			}
			body := map[string]any{"page_size": 100}
			if token != "" {
				body["continuation_token"] = token
			}
			if _, err := c.Do(ctx, "POST", "/stores/"+s.ID+"/read", body, &out); err != nil {
				return nil, err
			}
			n += len(out.Tuples)
			if out.Token == "" {
				break
			}
			token, truncated = out.Token, page == 9
		}
		attrs := map[string]any{"created_at": s.CreatedAt}
		state := map[string]any{"tuples": n, "tuples_truncated": truncated}
		if m != nil {
			state["model_id"], state["types"] = m.ID, len(m.TypeDefinitions)
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "openfga.store", Name: s.Name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

// Plan reads current state.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "openfga://" + u.Host
	switch r.Operation {
	case "openfga.create_store":
		name := provider.StringParam(r.Params, "name")
		if !storeNameRe.MatchString(name) {
			return nil, provider.Business("name must be 2-64 letters, digits, '.', '_' or '-'")
		}
		s, err := storeByName(ctx, c, name)
		if err != nil {
			return nil, err
		}
		ref := root + "/store/" + name
		if s != nil {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Facts: map[string]any{"store_id": s.ID},
				Changes: []provider.PlannedChange{{Action: "noop", Type: "openfga.store", ProviderRef: ref, Detail: "exists"}}}, nil
		}
		return &provider.Plan{Exact: true, TargetRef: ref, Statements: []string{"POST /stores {name:" + name + "}"},
			Changes: []provider.PlannedChange{{Action: "create", Type: "openfga.store", ProviderRef: ref}}}, nil
	case "openfga.write_model":
		m, err := parseModel(r)
		if err != nil {
			return nil, err
		}
		s, err := needStore(ctx, c, r)
		if err != nil {
			return nil, err
		}
		cur, err := latestModel(ctx, c, s.ID)
		if err != nil {
			return nil, err
		}
		ref := root + "/store/" + s.ID + "/model"
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"store_id": s.ID}}
		if cur != nil {
			pl.Facts["previous_model_id"] = cur.ID
		}
		if canonical(cur) == canonical(m) {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "openfga.model", ProviderRef: ref, Detail: "the latest model is identical"}}
			return pl, nil
		}
		was, now := shape(cur), shape(m)
		var added, removed []string
		for _, x := range now {
			if !slices.Contains(was, x) {
				added = append(added, x)
			}
		}
		for _, x := range was {
			if !slices.Contains(now, x) {
				removed = append(removed, x)
			}
		}
		pl.Facts["added"], pl.Facts["removed"] = orEmpty(added), orEmpty(removed)
		pl.Statements = []string{fmt.Sprintf("POST /stores/%s/authorization-models (%d types)", s.ID, len(m.TypeDefinitions))}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "openfga.model", ProviderRef: ref,
			Detail: fmt.Sprintf("+%d -%d types/relations", len(added), len(removed))}}
		if len(removed) > 0 {
			pl.Warnings = append(pl.Warnings, "removing "+strings.Join(removed, ", ")+" revokes access that depends on them, and their tuples stop being evaluated")
		}
		return pl, nil
	case "openfga.write_tuples":
		writes, deletes, err := tupleOps(r)
		if err != nil {
			return nil, err
		}
		s, err := needStore(ctx, c, r)
		if err != nil {
			return nil, err
		}
		w, d, err := pending(ctx, c, s.ID, writes, deletes)
		if err != nil {
			return nil, err
		}
		ref := root + "/store/" + s.ID + "/tuples"
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"store_id": s.ID, "already_present": len(writes) - len(w), "already_absent": len(deletes) - len(d)}}
		for _, t := range w {
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create", Type: "openfga.tuple", ProviderRef: ref, Detail: t.String()})
		}
		for _, t := range d {
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "delete", Type: "openfga.tuple", ProviderRef: ref, Detail: t.String()})
		}
		if len(pl.Changes) == 0 {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "openfga.tuple", ProviderRef: ref, Detail: "all tuples already as requested"}}
		}
		if len(d) > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d relationship(s) will be removed, which can revoke access", len(d)))
		}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Apply performs the change.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{pl.Changes[0].Detail}}, nil
	}
	c, _ := client(cn)
	switch r.Operation {
	case "openfga.create_store":
		var out store
		if _, err := c.Do(ctx, "POST", "/stores", map[string]any{"name": provider.StringParam(r.Params, "name")}, &out); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"store " + out.ID}}, nil
	case "openfga.write_model":
		m, _ := parseModel(r)
		var out struct {
			ID string `json:"authorization_model_id"`
		}
		if _, err := c.Do(ctx, "POST", "/stores/"+pl.Facts["store_id"].(string)+"/authorization-models", m, &out); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"model " + out.ID}}, nil
	case "openfga.write_tuples":
		writes, deletes, _ := tupleOps(r)
		sid := pl.Facts["store_id"].(string)
		w, d, err := pending(ctx, c, sid, writes, deletes)
		if err != nil {
			return nil, err
		}
		body := map[string]any{}
		if len(w) > 0 {
			body["writes"] = map[string]any{"tuple_keys": w}
		}
		if len(d) > 0 {
			body["deletes"] = map[string]any{"tuple_keys": d}
		}
		if _, err := c.Do(ctx, "POST", "/stores/"+sid+"/write", body, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%d written, %d deleted", len(w), len(d))}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify reads the store, the latest model or every tuple back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "openfga.create_store":
		s, err := storeByName(ctx, c, provider.StringParam(r.Params, "name"))
		if err != nil {
			return nil, err
		}
		checks = append(checks, provider.Check{Name: "store exists", Passed: s != nil})
	case "openfga.write_model":
		m, err := parseModel(r)
		if err != nil {
			return nil, err
		}
		s, err := needStore(ctx, c, r)
		if err != nil {
			return nil, err
		}
		cur, err := latestModel(ctx, c, s.ID)
		if err != nil {
			return nil, err
		}
		ok := canonical(cur) == canonical(m)
		detail := ""
		if cur != nil {
			detail = "latest model " + cur.ID
		}
		checks = append(checks, provider.Check{Name: "the latest model matches", Passed: ok, Detail: detail})
	case "openfga.write_tuples":
		writes, deletes, err := tupleOps(r)
		if err != nil {
			return nil, err
		}
		s, err := needStore(ctx, c, r)
		if err != nil {
			return nil, err
		}
		for _, t := range writes {
			ok, err := exists(ctx, c, s.ID, t)
			if err != nil {
				return nil, err
			}
			checks = append(checks, provider.Check{Name: "present " + t.String(), Passed: ok})
		}
		for _, t := range deletes {
			ok, err := exists(ctx, c, s.ID, t)
			if err != nil {
				return nil, err
			}
			checks = append(checks, provider.Check{Name: "absent " + t.String(), Passed: !ok})
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	for _, ch := range checks {
		if !ch.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}

// Check asks OpenFGA whether user has relation on object in the named store's latest model.
// It is used by tests and by callers that consult OpenFGA for decisions.
func (p *Provider) Check(ctx context.Context, cn provider.Connection, storeName string, t Tuple) (bool, error) {
	c, err := client(cn)
	if err != nil {
		return false, err
	}
	s, err := needStore(ctx, c, provider.ChangeRequest{Params: map[string]any{"store": storeName}})
	if err != nil {
		return false, err
	}
	var out struct {
		Allowed bool `json:"allowed"`
	}
	if _, err := c.Do(ctx, "POST", "/stores/"+s.ID+"/check", map[string]any{"tuple_key": t}, &out); err != nil {
		return false, err
	}
	return out.Allowed, nil
}
