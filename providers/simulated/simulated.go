// Package simulated is a SIMULATED provider for demos, UI development and CI.
//
// It never touches a real system. Every entity it produces is flagged simulated=true and the
// capability declaration says so; the API, UI and logs label it accordingly (CLAUDE.md rule 10).
package simulated

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "simulated"

// Provider is a fake topology of a small e-commerce platform.
//
// The fake "cluster" state lives in this process unless AETHER_SIMULATED_STATE_DIR names a
// directory shared by every worker (as in the Compose profile). A real system is one place that
// every worker reaches; with several workers and per-process state, the worker that verifies a
// change would read a different fake cluster from the one that applied it.
type Provider struct {
	mu    sync.Mutex
	state map[string]map[string]int // connection -> deployment -> replicas
	dir   string
}

// New returns a simulated provider.
func New() *Provider {
	return &Provider{state: map[string]map[string]int{}, dir: os.Getenv("AETHER_SIMULATED_STATE_DIR")}
}

var connIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

// load reads a connection's shared state from the state directory (nil when absent).
func (p *Provider) load(conn string) map[string]int {
	if p.dir == "" || !connIDRe.MatchString(conn) {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(p.dir, conn+".json"))
	if err != nil {
		return nil
	}
	var s map[string]int
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return s
}

// save writes a connection's state atomically (write then rename), so a reader never sees a
// partial file.
func (p *Provider) save(conn string, s map[string]int) error {
	if p.dir == "" || !connIDRe.MatchString(conn) {
		return nil
	}
	b, _ := json.Marshal(s)
	tmp, err := os.CreateTemp(p.dir, "."+conn+"-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(p.dir, conn+".json"))
}

var deployments = map[string]int{"storefront": 3, "checkout": 2, "payments": 2, "catalog": 2, "search": 1}

// Describe declares the simulated provider.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Simulated platform (demo)", Category: "simulation", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0", Simulated: true,
		TestedVersions: []string{"n/a"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "scenario", Type: "string", Default: "shop", Enum: []string{"shop"}, Description: "Demo topology"}},
		SecretHint: "No credentials needed.",
		Operations: []provider.OperationSpec{{
			Name: "simulated.scale_deployment", Title: "Scale deployment (simulated)", Support: provider.Supported, BaseRisk: "low",
			Description: "Changes the replica count of a simulated deployment.", Idempotent: true, PlanExact: true,
			Rollback: "scale back to the previous replica count",
			Undo:     provider.UndoBy("simulated.scale_deployment", "deployment", "replicas=$fact:current_replicas"),
			Params: []provider.ParamSpec{
				{Name: "deployment", Type: "string", Required: true, Enum: []string{"storefront", "checkout", "payments", "catalog", "search"}},
				{Name: "replicas", Type: "int", Required: true},
				{Name: "fail_verification", Type: "bool", Default: false, Description: "Demo: make the target drift back so verification fails"},
			},
		}},
		Limitations: []string{"SIMULATED: no real system is discovered or changed.", "State is held in worker memory and resets on restart."},
		CatalogIDs:  []string{"CAP-PRV-008"},
	}
}

// ValidateConfig accepts the demo scenario.
func (p *Provider) ValidateConfig(m map[string]any) error {
	if s := provider.StringParam(m, "scenario"); s != "" && s != "shop" {
		return fmt.Errorf("unknown scenario %q", s)
	}
	return nil
}

// Health always succeeds.
func (p *Provider) Health(context.Context, provider.Connection) error { return nil }

func (p *Provider) replicas(conn string) map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if shared := p.load(conn); shared != nil {
		p.state[conn] = shared
	}
	s, ok := p.state[conn]
	if !ok {
		s = map[string]int{}
		for k, v := range deployments {
			s[k] = v
		}
		p.state[conn] = s
	}
	out := map[string]int{}
	for k, v := range s {
		out[k] = v
	}
	return out
}

// Discover returns the simulated topology.
func (p *Provider) Discover(_ context.Context, c provider.Connection) (*provider.Observation, error) {
	rep := p.replicas(c.ID)
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"simulated": true}}
	ent := func(typ, name, ref string, attrs, state map[string]any) {
		if attrs == nil {
			attrs = map[string]any{}
		}
		attrs["simulated"] = true
		o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
	}
	rel := func(src, dst, typ, method string, conf float64) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: method, Confidence: conf})
	}
	cl := "sim://cluster/prod-eu-1"
	ent("k8s.cluster", "prod-eu-1", cl, map[string]any{"distribution": "k3s", "version": "1.31"}, map[string]any{"ready": true})
	for i := 1; i <= 3; i++ {
		n := fmt.Sprintf("%s/node/node-%d", cl, i)
		ent("host", fmt.Sprintf("node-%d", i), n, map[string]any{"cpu": 16, "memory_gb": 64}, map[string]any{"ready": true})
		rel(cl, n, "contains", provider.MethodObservedConfig, 1)
	}
	ns := cl + "/ns/shop"
	ent("k8s.namespace", "shop", ns, nil, nil)
	rel(cl, ns, "contains", provider.MethodObservedConfig, 1)
	for name := range deployments {
		d := ns + "/deploy/" + name
		ent("k8s.deployment", name, d, map[string]any{"image": "registry.local/shop/" + name + ":1.4.2"}, map[string]any{"replicas": rep[name], "ready_replicas": rep[name]})
		rel(ns, d, "contains", provider.MethodObservedConfig, 1)
	}
	db1 := "sim://pg/orders-primary"
	ent("postgres.server", "orders-primary", db1, map[string]any{"version": "16.4"}, map[string]any{"reachable": true})
	cache := "sim://redis/sessions"
	ent("cache", "sessions-redis", cache, map[string]any{"engine": "valkey 8"}, nil)
	topic := "sim://kafka/orders-events"
	ent("topic", "orders-events", topic, map[string]any{"partitions": 12}, nil)
	dep := func(a, b string, m string, c float64) { rel(ns+"/deploy/"+a, b, "depends_on", m, c) }
	dep("storefront", ns+"/deploy/catalog", provider.MethodObservedRuntime, 0.9)
	dep("storefront", ns+"/deploy/checkout", provider.MethodObservedRuntime, 0.9)
	dep("storefront", cache, provider.MethodObservedConfig, 1)
	dep("checkout", ns+"/deploy/payments", provider.MethodObservedRuntime, 0.85)
	dep("checkout", db1, provider.MethodObservedConfig, 1)
	dep("checkout", topic, provider.MethodDeclared, 0.8)
	dep("payments", db1, provider.MethodObservedConfig, 1)
	dep("search", ns+"/deploy/catalog", provider.MethodInferred, 0.4)
	dep("catalog", db1, provider.MethodObservedConfig, 1)
	return o, nil
}

func (p *Provider) parse(r provider.ChangeRequest) (string, int, error) {
	d := provider.StringParam(r.Params, "deployment")
	n := provider.IntParam(r.Params, "replicas", -1)
	if _, ok := deployments[d]; !ok {
		return "", 0, provider.Business("unknown deployment %q", d)
	}
	if n < 0 || n > 50 {
		return "", 0, provider.Business("replicas must be 0-50")
	}
	return d, n, nil
}

// Plan computes the replica change.
func (p *Provider) Plan(_ context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	d, n, err := p.parse(r)
	if err != nil {
		return nil, err
	}
	cur := p.replicas(c.ID)[d]
	ref := "sim://cluster/prod-eu-1/ns/shop/deploy/" + d
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"current_replicas": cur, "desired_replicas": n, "simulated": true}}
	if cur == n {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "k8s.deployment", ProviderRef: ref}}
		return pl, nil
	}
	pl.Statements = []string{fmt.Sprintf("[SIMULATED] kubectl -n shop scale deployment/%s --replicas=%d", d, n)}
	pl.Changes = []provider.PlannedChange{{Action: "update", Type: "k8s.deployment", ProviderRef: ref, Detail: fmt.Sprintf("replicas %d -> %d", cur, n)}}
	if n == 0 {
		pl.Warnings = append(pl.Warnings, "scaling to zero makes the service unavailable")
	}
	return pl, nil
}

// Apply updates the simulated state.
func (p *Provider) Apply(_ context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	d, n, err := p.parse(r)
	if err != nil {
		return nil, err
	}
	p.replicas(c.ID)
	p.mu.Lock()
	p.state[c.ID][d] = n
	if provider.BoolParam(r.Params, "fail_verification", false) {
		p.state[c.ID][d] = n + 1 // simulate a controller fighting the change (drift)
	}
	err = p.save(c.ID, p.state[c.ID])
	p.mu.Unlock()
	if err != nil {
		return nil, provider.Transient("[SIMULATED] could not write the shared simulated state", err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("[SIMULATED] deployment/%s scaled to %d", d, n)}}, nil
}

// Verify re-reads state independently.
func (p *Provider) Verify(_ context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	d, n, err := p.parse(r)
	if err != nil {
		return nil, err
	}
	got := p.replicas(c.ID)[d]
	ok := got == n
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{
		{Name: "observed replicas equal desired", Passed: ok, Detail: fmt.Sprintf("[SIMULATED] observed=%d desired=%d", got, n)},
	}}, nil
}
