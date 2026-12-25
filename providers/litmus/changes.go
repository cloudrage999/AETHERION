package litmus

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

type request struct {
	op, ns, name, experiment, deployment, sa string
	duration                                 int
}

func parse(r provider.ChangeRequest, cfg *kubeapi.Config) (request, error) {
	q := request{op: r.Operation, ns: provider.StringParam(r.Params, "namespace"), name: provider.StringParam(r.Params, "name"),
		experiment: provider.StringParam(r.Params, "experiment"), deployment: provider.StringParam(r.Params, "deployment"),
		sa: provider.StringParam(r.Params, "service_account"), duration: provider.IntParam(r.Params, "duration_s", 30)}
	if !nameRe.MatchString(q.ns) || !nameRe.MatchString(q.name) {
		return q, provider.Business("namespace and name must be DNS labels")
	}
	if cfg != nil && !cfg.Allows(q.ns) {
		return q, provider.WithCode(provider.Business("namespace %s is outside this connection's namespaces", q.ns), provider.CodeAuth)
	}
	switch q.op {
	case "litmus.run_experiment":
		if !nameRe.MatchString(q.experiment) || !nameRe.MatchString(q.deployment) || !nameRe.MatchString(q.sa) {
			return q, provider.Business("experiment, deployment and service_account are required names")
		}
		if q.duration < 1 || q.duration > 600 {
			return q, provider.Business("duration_s must be 1 to 600")
		}
	case "litmus.stop_engine":
	default:
		return q, provider.Business("unknown operation %q", q.op)
	}
	return q, nil
}

func (k *conn) prepare(ctx context.Context, r provider.ChangeRequest) (request, map[string]any, error) {
	q, err := parse(r, &k.c.Cfg)
	if err != nil {
		return q, nil, err
	}
	cur, err := k.c.Get(ctx, kubeapi.Path(gv, q.ns, "chaosengines", q.name))
	if err != nil {
		return q, nil, kubeapi.Classify(err)
	}
	return q, cur, nil
}

// target checks the Deployment opted in and returns its app label as key=value.
func (k *conn) target(ctx context.Context, q request) (string, error) {
	d, err := k.c.Get(ctx, "/apis/apps/v1/namespaces/"+q.ns+"/deployments/"+q.deployment)
	if err != nil {
		return "", kubeapi.Classify(err)
	}
	if d == nil {
		return "", provider.WithCode(provider.Business("deployment %s not found in %s", q.deployment, q.ns), provider.CodeNotFound)
	}
	if kubeapi.Str(d, "metadata", "labels", provider.FaultOptInLabel) != "allowed" {
		return "", provider.Business("deployment %s has not opted in to chaos (label %s=allowed)", q.deployment, provider.FaultOptInLabel)
	}
	sel, _ := kubeapi.Field(d, "spec", "selector", "matchLabels").(map[string]any)
	var parts []string
	for key, v := range sel {
		parts = append(parts, fmt.Sprintf("%s=%v", key, v))
	}
	if len(parts) != 1 {
		return "", provider.Business("deployment %s must select its pods by exactly one label for Litmus", q.deployment)
	}
	return parts[0], nil
}

func (q request) engine(label string) map[string]any {
	return map[string]any{"apiVersion": gv, "kind": "ChaosEngine",
		"metadata": map[string]any{"name": q.name, "namespace": q.ns, "labels": map[string]any{"app.kubernetes.io/managed-by": "aetherion"}},
		"spec": map[string]any{"engineState": "active", "chaosServiceAccount": q.sa, "jobCleanUpPolicy": "retain",
			"appinfo": map[string]any{"appns": q.ns, "applabel": label, "appkind": "deployment"},
			"experiments": []any{map[string]any{"name": q.experiment, "spec": map[string]any{"components": map[string]any{"env": []any{
				map[string]any{"name": "TOTAL_CHAOS_DURATION", "value": fmt.Sprint(q.duration)}}}}}}}}
}

// Plan checks the experiment, service account and target, and dry-runs the engine.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	q, cur, err := k.prepare(ctx, r)
	if err != nil {
		return nil, err
	}
	ref := "litmus://" + strings.TrimPrefix(k.c.Cfg.Server, "https://") + "/" + q.ns + "/chaosengines/" + q.name
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": cur != nil}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "litmus.engine", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	switch q.op {
	case "litmus.run_experiment":
		if cur != nil {
			if kubeapi.Str(cur, "metadata", "labels", "app.kubernetes.io/managed-by") == "aetherion" {
				return noop("engine already started")
			}
			return nil, provider.WithCode(provider.Business("chaos engine %s exists", q.name), provider.CodeConflict)
		}
		if x, err := k.c.Get(ctx, kubeapi.Path(gv, q.ns, "chaosexperiments", q.experiment)); err != nil || x == nil {
			if err == nil {
				err = provider.WithCode(provider.Business("chaos experiment %s is not installed in %s", q.experiment, q.ns), provider.CodeNotFound)
			}
			return nil, err
		}
		if sa, err := k.c.Get(ctx, "/api/v1/namespaces/"+q.ns+"/serviceaccounts/"+q.sa); err != nil || sa == nil {
			if err == nil {
				err = provider.WithCode(provider.Business("service account %s not found in %s", q.sa, q.ns), provider.CodeNotFound)
			}
			return nil, err
		}
		label, err := k.target(ctx, q)
		if err != nil {
			return nil, err
		}
		if _, err := k.c.Create(ctx, kubeapi.Path(gv, q.ns, "chaosengines", ""), q.engine(label), true); err != nil {
			return nil, kubeapi.Classify(err)
		}
		pl.Facts["target"] = q.ns + "/" + label
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "litmus.engine", ProviderRef: ref, Detail: q.experiment + " on " + q.deployment}}
		pl.Statements = []string{"POST " + kubeapi.Path(gv, q.ns, "chaosengines", "")}
		pl.Warnings = []string{fmt.Sprintf("%s disrupts deployment %s for %ds", q.experiment, q.deployment, q.duration)}
	case "litmus.stop_engine":
		if cur == nil {
			return nil, provider.WithCode(provider.Business("chaos engine %s not found", q.name), provider.CodeNotFound)
		}
		if kubeapi.Str(cur, "spec", "engineState") == "stop" {
			return noop("already stopping")
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "litmus.engine", ProviderRef: ref, Detail: "engineState=stop"}}
		pl.Statements = []string{"PATCH " + kubeapi.Path(gv, q.ns, "chaosengines", q.name)}
	}
	return pl, nil
}

// Apply re-reads and acts.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	q, cur, err := k.prepare(ctx, r)
	if err != nil {
		return nil, err
	}
	switch q.op {
	case "litmus.run_experiment":
		if cur != nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"engine already started"}}, nil
		}
		label, err := k.target(ctx, q)
		if err != nil {
			return nil, err
		}
		if _, err := k.c.Create(ctx, kubeapi.Path(gv, q.ns, "chaosengines", ""), q.engine(label), false); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"started engine " + q.name}}, nil
	default:
		if cur == nil {
			return nil, provider.WithCode(provider.Business("chaos engine %s not found", q.name), provider.CodeNotFound)
		}
		if _, err := k.c.MergePatch(ctx, kubeapi.Path(gv, q.ns, "chaosengines", q.name), map[string]any{"spec": map[string]any{"engineState": "stop"}}); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"stopping engine " + q.name}}, nil
	}
}

// Verify waits for the ChaosResult verdict (run) or the stopped engine (stop).
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	q, cur, err := k.prepare(ctx, r)
	if err != nil {
		return nil, err
	}
	poll := p.Poll
	if poll <= 0 {
		poll = 3 * time.Second
	}
	deadline := time.Now().Add(k.wait)
	var completedAt time.Time // when the engine first read completed with no verdict yet
	for {
		var ch []provider.Check
		done := false
		if q.op == "litmus.run_experiment" {
			exp := q.experiment
			for _, x := range anyList(kubeapi.Field(cur, "spec", "experiments")) {
				m, _ := x.(map[string]any)
				exp = fmt.Sprint(m["name"])
			}
			res, err := k.c.Get(ctx, kubeapi.Path(gv, q.ns, "chaosresults", q.name+"-"+exp))
			if err != nil {
				return nil, kubeapi.Classify(err)
			}
			phase, verdict := kubeapi.Str(res, "status", "experimentStatus", "phase"), kubeapi.Str(res, "status", "experimentStatus", "verdict")
			done = phase == "Completed" || verdict == "Fail" || verdict == "Stopped" || verdict == "Error"
			ch = []provider.Check{{Name: "Litmus verdict is Pass", Passed: verdict == "Pass", Detail: fmt.Sprintf("phase %s, verdict %s %s", phase, verdict, kubeapi.Str(res, "status", "experimentStatus", "failStep"))}}
			// The operator marks an engine completed when its runner gives up (for example, the
			// runner's service account may not read the ChaosEngine). A short grace lets the
			// result land; after it the run fails at once instead of waiting the whole wait.
			if !done && kubeapi.Str(cur, "status", "engineStatus") == "completed" {
				if completedAt.IsZero() {
					completedAt = time.Now()
				} else if time.Since(completedAt) > completedGrace {
					done = true
					ch = append(ch, provider.Check{Name: "engine completed with a verdict", Passed: false,
						Detail: "the ChaosEngine completed without a verdict" + k.engineEvents(ctx, q.ns, q.name)})
				}
			}
		} else {
			st := kubeapi.Str(cur, "status", "engineStatus")
			done = st == "stopped" || st == "completed"
			ch = []provider.Check{{Name: "engine stopped", Passed: st == "stopped" || st == "completed", Detail: "engineStatus " + st}}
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
		if cur, err = k.c.Get(ctx, kubeapi.Path(gv, q.ns, "chaosengines", q.name)); err != nil {
			return nil, kubeapi.Classify(err)
		}
	}
}

// completedGrace is how long a completed engine may go without a verdict before the run fails.
var completedGrace = 30 * time.Second

// engineEvents quotes the last warning-like events recorded for the engine, for the failure.
func (k *conn) engineEvents(ctx context.Context, ns, name string) string {
	evs, err := k.c.List(ctx, "/api/v1/namespaces/"+ns+"/events?fieldSelector=involvedObject.name%3D"+name)
	if err != nil || len(evs) == 0 {
		return ""
	}
	var out []string
	for _, e := range evs[max(0, len(evs)-3):] {
		out = append(out, kubeapi.Str(e, "reason")+": "+kubeapi.Str(e, "message"))
	}
	return "; events: " + strings.Join(out, " | ")
}
