package tekton

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

type request struct {
	op, ns, name, pipeline, sa string
	params                     map[string]string
	workspaces                 map[string]string
	timeout                    int
}

func parse(r provider.ChangeRequest, cfg *kubeapi.Config) (request, error) {
	q := request{op: r.Operation, ns: provider.StringParam(r.Params, "namespace"), name: provider.StringParam(r.Params, "name"),
		pipeline: provider.StringParam(r.Params, "pipeline"), sa: provider.StringParam(r.Params, "service_account"),
		timeout: provider.IntParam(r.Params, "timeout_minutes", 60), params: map[string]string{}, workspaces: map[string]string{}}
	if !nameRe.MatchString(q.ns) || !nameRe.MatchString(q.name) {
		return q, provider.Business("namespace and name must be DNS labels")
	}
	if cfg != nil && !cfg.Allows(q.ns) {
		return q, provider.WithCode(provider.Business("namespace %s is outside this connection's namespaces", q.ns), provider.CodeAuth)
	}
	switch q.op {
	case "tekton.run_pipeline":
		if !nameRe.MatchString(q.pipeline) {
			return q, provider.Business("pipeline is required")
		}
		if q.sa != "" && !nameRe.MatchString(q.sa) {
			return q, provider.Business("service_account is not a valid name")
		}
		if q.timeout < 1 || q.timeout > 24*60 {
			return q, provider.Business("timeout_minutes must be 1 to 1440")
		}
		if m, ok := r.Params["params"].(map[string]any); ok {
			for k, v := range m {
				if _, isStr := v.(string); !isStr {
					return q, provider.Business("param %s must be a string", k)
				}
				q.params[k] = v.(string)
			}
		}
		if m, ok := r.Params["workspaces"].(map[string]any); ok {
			for k, v := range m {
				s, _ := v.(string)
				kind, ref, _ := strings.Cut(s, ":")
				if !(s == "emptyDir" || ((kind == "pvc" || kind == "configmap" || kind == "secret") && nameRe.MatchString(ref))) {
					return q, provider.Business("workspace %s must be emptyDir, pvc:<claim>, configmap:<name> or secret:<name>", k)
				}
				q.workspaces[k] = s
			}
		}
	case "tekton.cancel_run", "tekton.delete_run":
	default:
		return q, provider.Business("unknown operation %q", q.op)
	}
	return q, nil
}

func (q request) object() map[string]any {
	spec := map[string]any{"pipelineRef": map[string]any{"name": q.pipeline}, "timeouts": map[string]any{"pipeline": fmt.Sprintf("%dm0s", q.timeout)}}
	var params []any
	for _, k := range sortedKeys(q.params) {
		params = append(params, map[string]any{"name": k, "value": q.params[k]})
	}
	if len(params) > 0 {
		spec["params"] = params
	}
	var ws []any
	for _, k := range sortedKeys(q.workspaces) {
		w := map[string]any{"name": k}
		kind, ref, _ := strings.Cut(q.workspaces[k], ":")
		switch kind {
		case "pvc":
			w["persistentVolumeClaim"] = map[string]any{"claimName": ref}
		case "configmap":
			w["configMap"] = map[string]any{"name": ref}
		case "secret":
			w["secret"] = map[string]any{"secretName": ref}
		default:
			w["emptyDir"] = map[string]any{}
		}
		ws = append(ws, w)
	}
	if len(ws) > 0 {
		spec["workspaces"] = ws
	}
	if q.sa != "" {
		spec["taskRunTemplate"] = map[string]any{"serviceAccountName": q.sa}
	}
	return map[string]any{"apiVersion": gv, "kind": "PipelineRun",
		"metadata": map[string]any{"name": q.name, "namespace": q.ns, "labels": map[string]any{"app.kubernetes.io/managed-by": "aetherion", "tekton.dev/pipeline": q.pipeline}}, "spec": spec}
}

func sortedKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (p *Provider) prepare(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*conn, request, map[string]any, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, request{}, nil, err
	}
	q, err := parse(r, &k.c.Cfg)
	if err != nil {
		return nil, q, nil, err
	}
	cur, err := k.c.Get(ctx, kubeapi.Path(gv, q.ns, "pipelineruns", q.name))
	if err != nil {
		return nil, q, nil, kubeapi.Classify(err)
	}
	return k, q, cur, nil
}

func finished(o map[string]any) bool { s, _, _ := succeeded(o); return s == "True" || s == "False" }

// Plan states the step; a new run is dry-run on the API server after checking the pipeline's params.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	k, q, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	ref := "tekton://" + strings.TrimPrefix(k.c.Cfg.Server, "https://") + "/" + q.ns + "/pipelinerun/" + q.name
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": cur != nil}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "tekton.pipeline_run", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	if cur != nil {
		s, reason, _ := succeeded(cur)
		pl.Facts["succeeded"], pl.Facts["reason"] = s, reason
	}
	switch q.op {
	case "tekton.run_pipeline":
		if cur != nil {
			if kubeapi.Str(cur, "metadata", "labels", "app.kubernetes.io/managed-by") == "aetherion" && kubeapi.Str(cur, "spec", "pipelineRef", "name") == q.pipeline {
				return noop("run already started")
			}
			return nil, provider.WithCode(provider.Business("pipeline run %s exists", q.name), provider.CodeConflict)
		}
		pipe, err := k.c.Get(ctx, kubeapi.Path(gv, q.ns, "pipelines", q.pipeline))
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		if pipe == nil {
			return nil, provider.WithCode(provider.Business("pipeline %s not found in %s", q.pipeline, q.ns), provider.CodeNotFound)
		}
		declared := map[string]bool{}
		var missing []string
		for _, pp := range anyList(kubeapi.Field(pipe, "spec", "params")) {
			m, _ := pp.(map[string]any)
			n := fmt.Sprint(m["name"])
			declared[n] = true
			if _, has := m["default"]; !has {
				if _, given := q.params[n]; !given {
					missing = append(missing, n)
				}
			}
		}
		for n := range q.params {
			if !declared[n] {
				return nil, provider.Business("pipeline %s has no parameter %s", q.pipeline, n)
			}
		}
		if len(missing) > 0 {
			return nil, provider.Business("pipeline %s needs parameters %s", q.pipeline, strings.Join(missing, ", "))
		}
		for _, w := range anyList(kubeapi.Field(pipe, "spec", "workspaces")) {
			m, _ := w.(map[string]any)
			if _, ok := q.workspaces[fmt.Sprint(m["name"])]; !ok && m["optional"] != true {
				return nil, provider.Business("pipeline %s needs workspace %v", q.pipeline, m["name"])
			}
		}
		if _, err := k.c.Create(ctx, kubeapi.Path(gv, q.ns, "pipelineruns", ""), q.object(), true); err != nil {
			return nil, kubeapi.Classify(err)
		}
		pl.Facts["tasks"] = len(anyList(kubeapi.Field(pipe, "spec", "tasks")))
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "tekton.pipeline_run", ProviderRef: ref, Detail: q.pipeline}}
		pl.Statements = []string{"POST " + kubeapi.Path(gv, q.ns, "pipelineruns", "")}
	case "tekton.cancel_run":
		if cur == nil {
			return nil, provider.WithCode(provider.Business("pipeline run %s not found", q.name), provider.CodeNotFound)
		}
		if finished(cur) {
			return noop("run already finished")
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "tekton.pipeline_run", ProviderRef: ref, Detail: "spec.status=Cancelled"}}
		pl.Statements = []string{"PATCH " + kubeapi.Path(gv, q.ns, "pipelineruns", q.name)}
	case "tekton.delete_run":
		if cur == nil {
			return noop("already absent")
		}
		if !finished(cur) {
			return nil, provider.Business("pipeline run %s is still running; cancel it first", q.name)
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "tekton.pipeline_run", ProviderRef: ref}}
		pl.Statements = []string{"DELETE " + kubeapi.Path(gv, q.ns, "pipelineruns", q.name)}
	}
	return pl, nil
}

// Apply re-reads and acts.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	k, q, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	path := kubeapi.Path(gv, q.ns, "pipelineruns", q.name)
	switch q.op {
	case "tekton.run_pipeline":
		if cur != nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"run already started"}}, nil
		}
		if _, err := k.c.Create(ctx, kubeapi.Path(gv, q.ns, "pipelineruns", ""), q.object(), false); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"started " + q.name}}, nil
	case "tekton.cancel_run":
		if cur == nil {
			return nil, provider.WithCode(provider.Business("pipeline run %s not found", q.name), provider.CodeNotFound)
		}
		if finished(cur) {
			return &provider.ApplyResult{Applied: false, Output: []string{"run already finished"}}, nil
		}
		if _, err := k.c.MergePatch(ctx, path, map[string]any{"spec": map[string]any{"status": "Cancelled"}}); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"cancelled " + q.name}}, nil
	default:
		if cur == nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"already absent"}}, nil
		}
		if !finished(cur) {
			return nil, provider.Business("pipeline run %s is running again; refusing", q.name)
		}
		if err := k.c.Delete(ctx, path); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"deleted " + q.name}}, nil
	}
}

// Verify waits for Tekton's outcome and names failed task runs.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	k, q, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	poll := p.Poll
	if poll <= 0 {
		poll = 3 * time.Second
	}
	deadline := time.Now().Add(k.wait)
	for {
		var ch []provider.Check
		done := false
		switch q.op {
		case "tekton.delete_run":
			done = cur == nil
			ch = []provider.Check{{Name: "run is gone", Passed: cur == nil}}
		default:
			s, reason, msg := "", "", ""
			if cur != nil {
				s, reason, msg = succeeded(cur)
			}
			done = s == "True" || s == "False"
			if q.op == "tekton.run_pipeline" {
				ch = []provider.Check{{Name: "Tekton reports Succeeded", Passed: s == "True", Detail: strings.TrimSpace(reason + " " + msg)}}
				if s == "False" {
					ch = append(ch, provider.Check{Name: "task runs", Passed: false, Detail: k.failedTasks(ctx, q.ns, cur)})
				}
			} else {
				ch = []provider.Check{{Name: "Tekton reports the run cancelled", Passed: s == "False" && strings.HasPrefix(reason, "Cancelled"), Detail: reason}}
			}
		}
		if done || time.Now().After(deadline) || ctx.Err() != nil {
			out := provider.Verified
			for _, c := range ch {
				if !c.Passed {
					out = provider.VerifyFailed
				}
			}
			if !done {
				ch = append(ch, provider.Check{Name: "finished within the wait", Passed: false, Detail: k.wait.String()})
				out = provider.VerifyFailed
			}
			return &provider.VerifyResult{Outcome: out, Checks: ch}, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(poll):
		}
		if cur, err = k.c.Get(ctx, kubeapi.Path(gv, q.ns, "pipelineruns", q.name)); err != nil {
			return nil, kubeapi.Classify(err)
		}
	}
}

func (k *conn) failedTasks(ctx context.Context, ns string, run map[string]any) string {
	var bad []string
	for _, c := range anyList(kubeapi.Field(run, "status", "childReferences")) {
		m, _ := c.(map[string]any)
		if m["kind"] != "TaskRun" {
			continue
		}
		tr, err := k.c.Get(ctx, kubeapi.Path(gv, ns, "taskruns", fmt.Sprint(m["name"])))
		if err != nil || tr == nil {
			continue
		}
		if s, reason, _ := succeeded(tr); s == "False" {
			bad = append(bad, fmt.Sprintf("%v (%s)", m["pipelineTaskName"], reason))
		}
	}
	if len(bad) == 0 {
		return "no failed task run found"
	}
	return "failed: " + strings.Join(bad, ", ")
}
