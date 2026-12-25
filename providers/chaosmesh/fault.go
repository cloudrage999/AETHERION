package chaosmesh

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// InjectFault applies one fault to a Deployment named namespace.deployment that carries
// io.aetherion.chaos=allowed, waits until Chaos Mesh reports it injected, and returns the revert,
// which deletes the experiment, waits for Chaos Mesh to remove it and for the Deployment to be
// fully available again.
func (p *Provider) InjectFault(ctx context.Context, cn provider.Connection, f provider.Fault) (func(context.Context) error, error) {
	c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	ns, dep, ok := strings.Cut(f.Target, ".")
	if !ok || !nameRe.MatchString(ns) || dep == "" {
		return nil, provider.WithCode(provider.Permanent("fault target must be namespace.deployment for Chaos Mesh", nil), provider.CodeInvalid)
	}
	if !c.Cfg.Allows(ns) {
		return nil, provider.WithCode(provider.Permanent("namespace "+ns+" is outside this connection's namespaces", nil), provider.CodeAuth)
	}
	d, err := c.Get(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments/"+dep)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	if d == nil {
		return nil, provider.WithCode(provider.Permanent("deployment "+f.Target+" not found", nil), provider.CodeInvalid)
	}
	if kubeapi.Str(d, "metadata", "labels", provider.FaultOptInLabel) != "allowed" {
		return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("deployment %s has not opted in (label %s=allowed)", f.Target, provider.FaultOptInLabel), nil), provider.CodeInvalid)
	}
	sel, _ := kubeapi.Field(d, "spec", "selector", "matchLabels").(map[string]any)
	if len(sel) == 0 {
		return nil, provider.WithCode(provider.Permanent("deployment "+f.Target+" has no matchLabels selector", nil), provider.CodeInvalid)
	}
	selector := map[string]any{"namespaces": []any{ns}, "labelSelectors": sel}
	name := fmt.Sprintf("aeth-%s-%d", f.Kind, time.Now().UnixNano()%1e9)
	meta := map[string]any{"name": name, "namespace": ns, "labels": map[string]any{"app.kubernetes.io/managed-by": "aetherion"}}
	dur := fmt.Sprintf("%ds", int(p.MaxFault.Seconds()))
	var plural string
	var obj map[string]any
	switch f.Kind {
	case "stop":
		plural = "podchaos"
		obj = map[string]any{"apiVersion": gv, "kind": "PodChaos", "metadata": meta, "spec": map[string]any{"action": "pod-kill", "mode": "one", "selector": selector}}
	case "pause":
		plural = "podchaos"
		obj = map[string]any{"apiVersion": gv, "kind": "PodChaos", "metadata": meta, "spec": map[string]any{"action": "pod-failure", "mode": "all", "selector": selector, "duration": dur}}
	case "disconnect":
		if !nameRe.MatchString(f.Network) {
			return nil, provider.WithCode(provider.Permanent("fault.network must name the namespace to partition from", nil), provider.CodeInvalid)
		}
		// Chaos Mesh partitions from the peer's pods; with none there it never injects.
		pods, err := c.List(ctx, "/api/v1/namespaces/"+f.Network+"/pods")
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		running := 0
		for _, pd := range pods {
			if kubeapi.Str(pd, "status", "phase") == "Running" {
				running++
			}
		}
		if running == 0 {
			return nil, provider.WithCode(provider.Permanent("namespace "+f.Network+" has no running pods to partition from", nil), provider.CodeInvalid)
		}
		plural = "networkchaos"
		obj = map[string]any{"apiVersion": gv, "kind": "NetworkChaos", "metadata": meta, "spec": map[string]any{"action": "partition", "mode": "all", "selector": selector,
			"direction": "both", "duration": dur, "target": map[string]any{"mode": "all", "selector": map[string]any{"namespaces": []any{f.Network}}}}}
	default:
		return nil, provider.WithCode(provider.Permanent("Chaos Mesh faults are stop, pause or disconnect", nil), provider.CodeInvalid)
	}
	path := kubeapi.Path(gv, ns, plural, name)
	if _, err := c.Create(ctx, kubeapi.Path(gv, ns, plural, ""), obj, false); err != nil {
		return nil, kubeapi.Classify(err)
	}
	revert := func(ctx context.Context) error {
		if err := c.Delete(ctx, path); err != nil {
			return kubeapi.Classify(err)
		}
		deadline := time.Now().Add(3 * time.Minute)
		for {
			o, err := c.Get(ctx, path)
			if err != nil {
				return kubeapi.Classify(err)
			}
			do, err := c.Get(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments/"+dep)
			if err != nil {
				return kubeapi.Classify(err)
			}
			want := kubeapi.Int(do, "spec", "replicas")
			if o == nil && kubeapi.Int(do, "status", "availableReplicas") >= want && kubeapi.Int(do, "status", "updatedReplicas") >= want {
				return nil
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				return provider.Transient(fmt.Sprintf("%s not recovered: experiment removed=%v, available replicas %d of %d", f.Target, o == nil, kubeapi.Int(do, "status", "availableReplicas"), want), nil)
			}
			time.Sleep(p.poll())
		}
	}
	// Injection must actually happen: Chaos Mesh reports AllInjected (pod-kill is done once it is).
	deadline := time.Now().Add(90 * time.Second)
	for {
		o, err := c.Get(ctx, path)
		if err == nil && o != nil && cond(o, "AllInjected") {
			return revert, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			_ = revert(context.Background())
			return nil, provider.Transient("Chaos Mesh did not report the fault injected within 90s"+failure(o), nil)
		}
		time.Sleep(p.poll())
	}
}

// failure quotes Chaos Mesh's own reason when a record failed, so a stuck injection says why.
func failure(o map[string]any) string {
	recs, _ := kubeapi.Field(o, "status", "experiment", "containerRecords").([]any)
	for _, r := range recs {
		m, _ := r.(map[string]any)
		evs, _ := m["events"].([]any)
		for i := len(evs) - 1; i >= 0; i-- {
			e, _ := evs[i].(map[string]any)
			if e["type"] == "Failed" {
				return fmt.Sprintf(" (%v: %v)", m["id"], e["message"])
			}
		}
	}
	return ""
}
