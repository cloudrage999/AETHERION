// Package chaosmesh is the first-party Chaos Mesh provider (part of CAP-INT-096). Chaos Mesh
// injects faults into Kubernetes workloads through custom resources. AETHERION uses it as the
// fault injector for its own fault experiments on Kubernetes (steady-state probe, approval,
// auto-abort and evidence stay in AETHERION; see CAP-NEX-029): a Deployment that opted in with the
// io.aetherion.chaos=allowed label can have a pod killed, its pods made unavailable, or its
// network partitioned from a namespace, always time-bounded and reverted. The provider also
// discovers every Chaos Mesh experiment and schedule on the cluster, and can stop one.
package chaosmesh

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// Name is the provider identifier.
const Name = "chaosmesh"

const gv = "chaos-mesh.org/v1alpha1"

// Kinds of Chaos Mesh objects discovered (plural to entity type).
var kinds = map[string]string{"podchaos": "PodChaos", "networkchaos": "NetworkChaos", "stresschaos": "StressChaos", "iochaos": "IOChaos",
	"timechaos": "TimeChaos", "dnschaos": "DNSChaos", "httpchaos": "HTTPChaos", "schedules": "Schedule", "workflows": "Workflow"}

// Provider implements provider.Provider and provider.FaultInjector for Chaos Mesh.
type Provider struct {
	Poll time.Duration
	// MaxFault bounds every injected fault; the experiment reverts earlier.
	MaxFault time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 2 * time.Second, MaxFault: 15 * time.Minute} }

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	cfg := append([]provider.ParamSpec{}, kubeapi.ConfigParams...)
	return provider.Capabilities{
		Name: Name, DisplayName: "Chaos Mesh", Category: "testing", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Chaos Mesh 2.7 CRDs on k3s 1.31 (controller simulated in this repository's tests; real Chaos Mesh in the CI kind job)"},
		Discover:       provider.Supported, Config: cfg, SecretHint: kubeapi.SecretHint,
		Operations: []provider.OperationSpec{
			{Name: "chaosmesh.stop_experiment", Title: "Stop experiment", Support: provider.Supported, BaseRisk: "low", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a Chaos Mesh experiment or schedule so Chaos Mesh recovers its targets; verified when it is gone.", Rollback: "re-create it in Chaos Mesh",
				Params: []provider.ParamSpec{{Name: "namespace", Type: "string", Required: true}, {Name: "kind", Type: "string", Required: true, Description: "podchaos, networkchaos, stresschaos, iochaos, timechaos, dnschaos, httpchaos, schedules or workflows"},
					{Name: "name", Type: "string", Required: true}}},
		},
		Limitations: []string{"Fault experiments target a Deployment as namespace.deployment, which must carry io.aetherion.chaos=allowed; stop kills one pod, pause makes its pods fail for the duration, disconnect partitions its pods from the pods of fault.network (a namespace).",
			"Stress, IO, time, DNS and HTTP chaos are discovered, not created.",
			"In this repository's own test environment pods cannot start, so Chaos Mesh's controller and the Deployment's readiness are simulated against the real CRDs on a real API server; the CI kind job runs real Chaos Mesh."},
		CatalogIDs: []string{"CAP-INT-096"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	if _, err := kubeapi.ParseConfig(m); err != nil {
		return provider.Permanent(err.Error(), nil)
	}
	return nil
}

func open(ctx context.Context, cn provider.Connection) (*kubeapi.Client, error) {
	c, err := kubeapi.New(cn, "chaosmesh-provider")
	if err != nil {
		return nil, err
	}
	ok, err := c.Served(ctx, gv)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	if !ok {
		return nil, provider.Business("Chaos Mesh is not installed on this cluster (chaos-mesh.org/v1alpha1 is not served)")
	}
	return c, nil
}

// Health checks that Chaos Mesh's API is served.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	_, err := open(ctx, cn)
	return err
}

func cond(o map[string]any, typ string) bool {
	for _, c := range anyList(kubeapi.Field(o, "status", "conditions")) {
		m, _ := c.(map[string]any)
		if m["type"] == typ {
			return m["status"] == "True"
		}
	}
	return false
}

func anyList(v any) []any { l, _ := v.([]any); return l }

// Discover reads every Chaos Mesh experiment, schedule and workflow.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	root := "chaosmesh://" + strings.TrimPrefix(c.Cfg.Server, "https://")
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"physical machine chaos", "experiment events"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "chaosmesh.installation", Name: c.Cfg.Server, ProviderRef: root, ObservedState: map[string]any{"crds": true}})
	for plural, kind := range kinds {
		items, err := c.List(ctx, kubeapi.Path(gv, "", plural, ""))
		if err != nil {
			if kubeapi.IsNotFound(err) {
				continue
			}
			return nil, kubeapi.Classify(err)
		}
		for _, it := range items {
			n, ns := kubeapi.Str(it, "metadata", "name"), kubeapi.Str(it, "metadata", "namespace")
			if !c.Cfg.Allows(ns) {
				continue
			}
			ref := root + "/" + ns + "/" + plural + "/" + n
			attrs := map[string]any{"kind": kind, "namespace": ns, "action": kubeapi.Str(it, "spec", "action"), "duration": kubeapi.Str(it, "spec", "duration"),
				"managed_by_aetherion": kubeapi.Str(it, "metadata", "labels", "app.kubernetes.io/managed-by") == "aetherion"}
			if plural == "schedules" {
				attrs["schedule"], attrs["type"] = kubeapi.Str(it, "spec", "schedule"), kubeapi.Str(it, "spec", "type")
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "chaosmesh.experiment", Name: n, ProviderRef: ref, Attrs: attrs,
				ObservedState: map[string]any{"selected": cond(it, "Selected"), "injected": cond(it, "AllInjected"), "recovered": cond(it, "AllRecovered"), "paused": cond(it, "Paused"),
					"desired_phase": kubeapi.Str(it, "status", "experiment", "desiredPhase")}})
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		}
	}
	return o, nil
}

type stopReq struct{ ns, plural, name string }

func parseStop(r provider.ChangeRequest, cfg *kubeapi.Config) (stopReq, error) {
	q := stopReq{provider.StringParam(r.Params, "namespace"), provider.StringParam(r.Params, "kind"), provider.StringParam(r.Params, "name")}
	if r.Operation != "chaosmesh.stop_experiment" {
		return q, provider.Business("unknown operation %q", r.Operation)
	}
	if kinds[q.plural] == "" {
		return q, provider.Business("kind must be one of podchaos, networkchaos, stresschaos, iochaos, timechaos, dnschaos, httpchaos, schedules, workflows")
	}
	if !nameRe.MatchString(q.ns) || !nameRe.MatchString(q.name) {
		return q, provider.Business("namespace and name must be DNS labels")
	}
	if cfg != nil && !cfg.Allows(q.ns) {
		return q, provider.WithCode(provider.Business("namespace %s is outside this connection's namespaces", q.ns), provider.CodeAuth)
	}
	return q, nil
}

func (p *Provider) stopPrep(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*kubeapi.Client, stopReq, map[string]any, error) {
	c, err := open(ctx, cn)
	if err != nil {
		return nil, stopReq{}, nil, err
	}
	q, err := parseStop(r, &c.Cfg)
	if err != nil {
		return nil, q, nil, err
	}
	cur, err := c.Get(ctx, kubeapi.Path(gv, q.ns, q.plural, q.name))
	if err != nil {
		return nil, q, nil, kubeapi.Classify(err)
	}
	return c, q, cur, nil
}

// Plan states whether the experiment exists.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, q, cur, err := p.stopPrep(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	ref := "chaosmesh://" + strings.TrimPrefix(c.Cfg.Server, "https://") + "/" + q.ns + "/" + q.plural + "/" + q.name
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": cur != nil}}
	if cur == nil {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "chaosmesh.experiment", ProviderRef: ref, Detail: "already gone"}}
		return pl, nil
	}
	pl.Facts["injected"], pl.Facts["spec"] = cond(cur, "AllInjected"), cur["spec"]
	pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "chaosmesh.experiment", ProviderRef: ref, Detail: "Chaos Mesh recovers the targets"}}
	pl.Statements = []string{"DELETE " + kubeapi.Path(gv, q.ns, q.plural, q.name)}
	return pl, nil
}

// Apply deletes the experiment.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	c, q, cur, err := p.stopPrep(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return &provider.ApplyResult{Applied: false, Output: []string{"already gone"}}, nil
	}
	if err := c.Delete(ctx, kubeapi.Path(gv, q.ns, q.plural, q.name)); err != nil {
		return nil, kubeapi.Classify(err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("deleted %s/%s", q.plural, q.name)}}, nil
}

// Verify waits (up to two minutes) for Chaos Mesh to finish recovery and remove the object.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, q, cur, err := p.stopPrep(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for cur != nil && time.Now().Before(deadline) && ctx.Err() == nil {
		time.Sleep(p.poll())
		if cur, err = c.Get(ctx, kubeapi.Path(gv, q.ns, q.plural, q.name)); err != nil {
			return nil, kubeapi.Classify(err)
		}
	}
	out := provider.Verified
	if cur != nil {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: "experiment is gone (targets recovered)", Passed: cur == nil}}}, nil
}

func (p *Provider) poll() time.Duration {
	if p.Poll <= 0 {
		return 2 * time.Second
	}
	return p.Poll
}
