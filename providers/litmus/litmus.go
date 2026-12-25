// Package litmus is the first-party LitmusChaos provider (part of CAP-INT-096). Litmus runs
// chaos experiments through ChaosEngine resources that reference ChaosExperiment definitions
// and report a ChaosResult with a verdict. AETHERION discovers engines, experiments and results,
// and through the change pipeline starts an engine against a Deployment that opted in with the
// io.aetherion.chaos=allowed label, and stops a running engine. A run is verified only when Litmus
// records the Pass verdict; Fail or Stopped is verification_failed.
package litmus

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
const Name = "litmus"

const gv = "litmuschaos.io/v1alpha1"

// Provider implements provider.Provider for Litmus.
type Provider struct {
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	ns := provider.ParamSpec{Name: "namespace", Type: "string", Required: true}
	name := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Chaos engine name"}
	cfg := append([]provider.ParamSpec{}, kubeapi.ConfigParams...)
	cfg = append(cfg, provider.ParamSpec{Name: "wait_seconds", Type: "int", Default: 900, Description: "How long verification waits for the verdict"})
	return provider.Capabilities{
		Name: Name, DisplayName: "LitmusChaos", Category: "testing", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Litmus chaos-operator 3.12 CRDs on k3s 1.31 (operator simulated in this repository's tests; real Litmus in the CI kind job)"},
		Discover:       provider.Supported, Config: cfg, SecretHint: kubeapi.SecretHint,
		Operations: []provider.OperationSpec{
			{Name: "litmus.run_experiment", Title: "Run chaos experiment", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Starts a ChaosEngine running one installed ChaosExperiment against an opted-in Deployment; verified when the ChaosResult verdict is Pass.",
				Rollback:    "litmus.stop_engine",
				Params: []provider.ParamSpec{ns, name, {Name: "experiment", Type: "string", Required: true, Description: "ChaosExperiment in the namespace, such as pod-delete"},
					{Name: "deployment", Type: "string", Required: true, Description: "Target Deployment (must carry io.aetherion.chaos=allowed)"},
					{Name: "service_account", Type: "string", Required: true, Description: "Service account the experiment runs as"},
					{Name: "duration_s", Type: "int", Description: "TOTAL_CHAOS_DURATION (default 30, at most 600)"}}},
			{Name: "litmus.stop_engine", Title: "Stop chaos engine", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Sets engineState to stop so Litmus aborts the experiment; verified when the engine reports stopped.", Rollback: "litmus.run_experiment again",
				Params: []provider.ParamSpec{ns, name}},
		},
		Limitations: []string{"ChaosExperiment definitions (from ChaosHub) and the experiment service account with its RBAC are installed outside AETHERION.",
			"Litmus ChaosCenter (portal, workflows, probes) is not managed; only the chaos-operator resources.",
			"In this repository's own test environment pods cannot start, so the chaos-operator is simulated against the real Litmus CRDs on a real API server; the CI kind job runs the real operator."},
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

type conn struct {
	c    *kubeapi.Client
	wait time.Duration
}

func open(ctx context.Context, cn provider.Connection) (*conn, error) {
	c, err := kubeapi.New(cn, "litmus-provider")
	if err != nil {
		return nil, err
	}
	ok, err := c.Served(ctx, gv)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	if !ok {
		return nil, provider.Business("Litmus is not installed on this cluster (litmuschaos.io/v1alpha1 is not served)")
	}
	w := provider.IntParam(cn.Config, "wait_seconds", 900)
	if w < 1 || w > 86400 {
		w = 900
	}
	return &conn{c: c, wait: time.Duration(w) * time.Second}, nil
}

// Health checks that Litmus's API is served.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	_, err := open(ctx, cn)
	return err
}

// Discover reads engines, experiments and results.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	root := "litmus://" + strings.TrimPrefix(k.c.Cfg.Server, "https://")
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"ChaosCenter workflows", "probes"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "litmus.installation", Name: k.c.Cfg.Server, ProviderRef: root, ObservedState: map[string]any{"crds": true}})
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	ref := func(ns, kind, n string) string { return root + "/" + ns + "/" + kind + "/" + n }
	for _, plural := range []string{"chaosexperiments", "chaosengines", "chaosresults"} {
		items, err := k.c.List(ctx, kubeapi.Path(gv, "", plural, ""))
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		for _, it := range items {
			n, ns := kubeapi.Str(it, "metadata", "name"), kubeapi.Str(it, "metadata", "namespace")
			if !k.c.Cfg.Allows(ns) {
				continue
			}
			r := ref(ns, plural, n)
			e := provider.EntityObservation{Name: n, ProviderRef: r, Attrs: map[string]any{"namespace": ns}, ObservedState: map[string]any{}}
			switch plural {
			case "chaosexperiments":
				e.Type = "litmus.experiment"
				e.Attrs["image"] = kubeapi.Str(it, "spec", "definition", "image")
			case "chaosengines":
				e.Type = "litmus.engine"
				e.Attrs["target"] = kubeapi.Str(it, "spec", "appinfo", "appns") + "/" + kubeapi.Str(it, "spec", "appinfo", "applabel")
				e.ObservedState["engine_state"], e.ObservedState["status"] = kubeapi.Str(it, "spec", "engineState"), kubeapi.Str(it, "status", "engineStatus")
				for _, x := range anyList(kubeapi.Field(it, "spec", "experiments")) {
					m, _ := x.(map[string]any)
					rel(r, ref(ns, "chaosexperiments", fmt.Sprint(m["name"])), "runs")
				}
			case "chaosresults":
				e.Type = "litmus.result"
				e.ObservedState["phase"], e.ObservedState["verdict"] = kubeapi.Str(it, "status", "experimentStatus", "phase"), kubeapi.Str(it, "status", "experimentStatus", "verdict")
				if eng := kubeapi.Str(it, "spec", "engine"); eng != "" {
					rel(ref(ns, "chaosengines", eng), r, "produced")
				}
			}
			o.Entities = append(o.Entities, e)
			rel(root, r, "contains")
		}
	}
	return o, nil
}

func anyList(v any) []any { l, _ := v.([]any); return l }
