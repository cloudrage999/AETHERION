// Package tekton is the first-party Tekton Pipelines provider (CAP-INT-028). Tekton runs CI/CD
// pipelines as Kubernetes resources. AETHERION discovers pipelines, tasks and recent pipeline
// runs with their outcome, and through the change pipeline starts a run of an existing
// pipeline with parameters and workspaces, cancels a running one and deletes finished runs.
// A run is verified only when Tekton reports it Succeeded; a failed, cancelled or timed-out run
// is verification_failed, with the failing task runs named.
package tekton

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// Name is the provider identifier.
const Name = "tekton"

const gv = "tekton.dev/v1"

// Provider implements provider.Provider for Tekton.
type Provider struct {
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	ns := provider.ParamSpec{Name: "namespace", Type: "string", Required: true}
	name := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Pipeline run name"}
	cfg := append([]provider.ParamSpec{}, kubeapi.ConfigParams...)
	cfg = append(cfg, provider.ParamSpec{Name: "wait_seconds", Type: "int", Default: 3600, Description: "How long verification waits for a run"},
		provider.ParamSpec{Name: "recent_runs", Type: "int", Default: 50, Description: "Pipeline runs per namespace kept in discovery (newest first)"})
	return provider.Capabilities{
		Name: Name, DisplayName: "Tekton Pipelines", Category: "ci", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Tekton Pipelines 1.0 CRDs on k3s 1.31 (controller simulated in this repository's tests; real Tekton in the CI kind job)"},
		Discover:       provider.Supported, Config: cfg, SecretHint: kubeapi.SecretHint,
		Operations: []provider.OperationSpec{
			{Name: "tekton.run_pipeline", Title: "Run pipeline", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Starts a PipelineRun of an existing Pipeline with parameters and workspaces; verified when Tekton reports Succeeded.",
				Rollback:    "tekton.cancel_run while it runs; what the pipeline did is the pipeline's own",
				Params: []provider.ParamSpec{ns, name, {Name: "pipeline", Type: "string", Required: true}, {Name: "params", Type: "map", Description: "Pipeline parameters (strings)"},
					{Name: "workspaces", Type: "map", Description: "Workspace name to emptyDir, or to pvc:<claim> / configmap:<name> / secret:<name>"},
					{Name: "service_account", Type: "string"}, {Name: "timeout_minutes", Type: "int", Description: "Run timeout (default 60)"}}},
			{Name: "tekton.cancel_run", Title: "Cancel run", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Cancels a running PipelineRun (running tasks are stopped, finally tasks skipped); verified when Tekton reports it cancelled.", Rollback: "tekton.run_pipeline again",
				Params: []provider.ParamSpec{ns, name}},
			{Name: "tekton.delete_run", Title: "Delete finished run", Support: provider.Supported, BaseRisk: "low", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a finished PipelineRun and its TaskRuns (logs in pods go with them). Running runs are refused.", Rollback: "none",
				Params: []provider.ParamSpec{ns, name}},
		},
		Limitations: []string{"Pipelines and tasks are defined as code (in Git, applied by GitOps or the Kubernetes provider) and discovered, not edited here.",
			"Triggers (EventListeners), Chains signing and Results are not managed.",
			"Workspaces bind to emptyDir, an existing claim, config map or secret; volume claim templates are not offered.",
			"In this repository's own test environment pods cannot start, so Tekton's controller is simulated against the real Tekton CRDs on a real API server; the CI kind job runs real Tekton."},
		CatalogIDs: []string{"CAP-INT-028"},
	}
}

type conn struct {
	c      *kubeapi.Client
	wait   time.Duration
	recent int
}

func open(ctx context.Context, cn provider.Connection) (*conn, error) {
	c, err := kubeapi.New(cn, "tekton-provider")
	if err != nil {
		return nil, err
	}
	ok, err := c.Served(ctx, gv)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	if !ok {
		return nil, provider.Business("Tekton Pipelines is not installed on this cluster (tekton.dev/v1 is not served)")
	}
	w := provider.IntParam(cn.Config, "wait_seconds", 3600)
	if w < 1 || w > 86400 {
		w = 3600
	}
	r := provider.IntParam(cn.Config, "recent_runs", 50)
	if r < 1 || r > 1000 {
		r = 50
	}
	return &conn{c: c, wait: time.Duration(w) * time.Second, recent: r}, nil
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	if _, err := kubeapi.ParseConfig(m); err != nil {
		return provider.Permanent(err.Error(), nil)
	}
	return nil
}

// Health checks that Tekton's API is served and pipelines are listable.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	k, err := open(ctx, cn)
	if err != nil {
		return err
	}
	_, err = k.c.List(ctx, k.scope("pipelines"))
	if err != nil {
		return kubeapi.Classify(err)
	}
	return nil
}

func (k *conn) scope(plural string) string {
	if len(k.c.Cfg.Namespaces) == 1 {
		return kubeapi.Path(gv, k.c.Cfg.Namespaces[0], plural, "")
	}
	return kubeapi.Path(gv, "", plural, "")
}

// succeeded reads the Succeeded condition: status True/False/Unknown and the reason.
func succeeded(o map[string]any) (status, reason, message string) {
	cs, _ := kubeapi.Field(o, "status", "conditions").([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		if m["type"] == "Succeeded" {
			s, _ := m["status"].(string)
			r, _ := m["reason"].(string)
			msg, _ := m["message"].(string)
			return s, r, msg
		}
	}
	return "", "", ""
}

// Discover reads pipelines, tasks and recent pipeline runs.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	root := "tekton://" + strings.TrimPrefix(k.c.Cfg.Server, "https://")
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"task run logs", "triggers", "custom runs"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "tekton.installation", Name: k.c.Cfg.Server, ProviderRef: root, ObservedState: map[string]any{"crds": true}})
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	ref := func(ns, kind, n string) string { return root + "/" + ns + "/" + kind + "/" + n }
	for _, plural := range []string{"tasks", "pipelines"} {
		items, err := k.c.List(ctx, k.scope(plural))
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		for _, it := range items {
			n, ns := kubeapi.Str(it, "metadata", "name"), kubeapi.Str(it, "metadata", "namespace")
			if !k.c.Cfg.Allows(ns) {
				continue
			}
			attrs := map[string]any{"namespace": ns, "description": kubeapi.Str(it, "spec", "description")}
			var params []string
			for _, pp := range anyList(kubeapi.Field(it, "spec", "params")) {
				m, _ := pp.(map[string]any)
				params = append(params, fmt.Sprint(m["name"]))
			}
			attrs["params"] = params
			r := ref(ns, plural[:len(plural)-1], n)
			if plural == "pipelines" {
				var tasks []string
				for _, t := range anyList(kubeapi.Field(it, "spec", "tasks")) {
					m, _ := t.(map[string]any)
					tasks = append(tasks, fmt.Sprint(m["name"]))
					if tr, ok := m["taskRef"].(map[string]any); ok && tr["name"] != nil && tr["kind"] != "ClusterTask" {
						rel(r, ref(ns, "task", fmt.Sprint(tr["name"])), "uses")
					}
				}
				attrs["tasks"] = tasks
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "tekton." + plural[:len(plural)-1], Name: n, ProviderRef: r, Attrs: attrs})
			rel(root, r, "contains")
		}
	}
	runs, err := k.c.List(ctx, k.scope("pipelineruns"))
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	sort.Slice(runs, func(i, j int) bool {
		return kubeapi.Str(runs[i], "metadata", "creationTimestamp") > kubeapi.Str(runs[j], "metadata", "creationTimestamp")
	})
	perNS := map[string]int{}
	for _, it := range runs {
		n, ns := kubeapi.Str(it, "metadata", "name"), kubeapi.Str(it, "metadata", "namespace")
		if !k.c.Cfg.Allows(ns) || perNS[ns] >= k.recent {
			continue
		}
		perNS[ns]++
		st, reason, _ := succeeded(it)
		pl := kubeapi.Str(it, "spec", "pipelineRef", "name")
		r := ref(ns, "pipelinerun", n)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "tekton.pipeline_run", Name: n, ProviderRef: r,
			Attrs: map[string]any{"namespace": ns, "pipeline": pl},
			ObservedState: map[string]any{"succeeded": st, "reason": reason, "started_at": kubeapi.Str(it, "status", "startTime"),
				"completed_at": kubeapi.Str(it, "status", "completionTime"), "task_runs": len(anyList(kubeapi.Field(it, "status", "childReferences")))}})
		if pl != "" {
			rel(ref(ns, "pipeline", pl), r, "ran")
		}
	}
	return o, nil
}

func anyList(v any) []any { l, _ := v.([]any); return l }
