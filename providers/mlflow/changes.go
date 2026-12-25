package mlflow

import (
	"context"
	"fmt"
	"net/url"
	"strconv"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

type params struct {
	model, version, alias, key, value, desc, metric string
	min, max                                        *float64
}

func num(m map[string]any, k string) (*float64, error) {
	v, ok := m[k]
	if !ok || v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case float64:
		return &x, nil
	case int:
		f := float64(x)
		return &f, nil
	case string:
		f, err := strconv.ParseFloat(x, 64)
		if err != nil {
			return nil, provider.Business("%s must be a number", k)
		}
		return &f, nil
	}
	return nil, provider.Business("%s must be a number", k)
}

func parse(r provider.ChangeRequest) (params, error) {
	s := func(k string) string { return provider.StringParam(r.Params, k) }
	p := params{model: s("model"), version: s("version"), alias: s("alias"), key: s("key"), value: s("value"), desc: s("description"), metric: s("metric")}
	if !modelRe.MatchString(p.model) {
		return p, provider.Business("model must be a registered model name")
	}
	var err error
	if p.min, err = num(r.Params, "min"); err != nil {
		return p, err
	}
	if p.max, err = num(r.Params, "max"); err != nil {
		return p, err
	}
	needVersion := func() error {
		if _, err := strconv.Atoi(p.version); err != nil {
			return provider.Business("version must be a model version number")
		}
		return nil
	}
	switch r.Operation {
	case "mlflow.create_model":
		if len(p.desc) > 5000 {
			return p, provider.Business("description is at most 5000 characters")
		}
	case "mlflow.set_version_tag":
		if err := needVersion(); err != nil {
			return p, err
		}
		if !keyRe.MatchString(p.key) || len(p.value) > 5000 {
			return p, provider.Business("key (letters, digits, _ . / - and spaces) and value (at most 5000 characters) are required")
		}
	case "mlflow.set_alias":
		if err := needVersion(); err != nil {
			return p, err
		}
		if !aliasRe.MatchString(p.alias) || p.alias == "latest" {
			return p, provider.Business("alias must be letters, digits and _ (and not latest, which MLflow reserves)")
		}
		if (p.min != nil || p.max != nil) != (p.metric != "") {
			return p, provider.Business("a metric gate needs metric and min or max")
		}
	case "mlflow.delete_alias":
		if !aliasRe.MatchString(p.alias) {
			return p, provider.Business("alias must be letters, digits and _")
		}
	default:
		return p, provider.Business("unknown operation %q", r.Operation)
	}
	return p, nil
}

func aliasOf(m *registeredModel, a string) string {
	if m == nil {
		return ""
	}
	for _, x := range m.Aliases {
		if x.Alias == a {
			return x.Version
		}
	}
	return ""
}

// gate checks the version is ready and, when asked, its run's metric is within bounds.
func gate(ctx context.Context, c *restclient.Client, p params) (map[string]any, error) {
	v, err := getVersion(ctx, c, p.model, p.version)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, provider.WithCode(provider.Business("%s version %s not found", p.model, p.version), provider.CodeNotFound)
	}
	if v.Status != "READY" {
		return nil, provider.Business("%s version %s is %s, not READY", p.model, p.version, v.Status)
	}
	facts := map[string]any{"run_id": v.RunID}
	if p.metric == "" {
		return facts, nil
	}
	if v.RunID == "" {
		return nil, provider.Business("version %s has no source run to read %s from", p.version, p.metric)
	}
	val, ok, err := runMetric(ctx, c, v.RunID, p.metric)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, provider.Business("run %s has no metric %s", v.RunID, p.metric)
	}
	facts["metric"], facts["metric_value"] = p.metric, val
	if p.min != nil && val < *p.min {
		return nil, provider.Business("gate failed: %s is %s, below the minimum %s", p.metric, fmtf(val), fmtf(*p.min))
	}
	if p.max != nil && val > *p.max {
		return nil, provider.Business("gate failed: %s is %s, above the maximum %s", p.metric, fmtf(val), fmtf(*p.max))
	}
	return facts, nil
}

func (pv *Provider) ref(c *restclient.Client, p params) string {
	u, _ := url.Parse(c.Base)
	r := "mlflow://" + u.Host + u.Path + "/model/" + p.model
	if p.version != "" {
		r += "/version/" + p.version
	}
	return r
}

// Plan reads the registry and states the exact steps.
func (pv *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	p, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	m, err := getModel(ctx, c, p.model)
	if err != nil {
		return nil, err
	}
	ref := pv.ref(c, p)
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"model_exists": m != nil}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "mlflow.registered_model", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	if m == nil && r.Operation != "mlflow.create_model" {
		return nil, provider.WithCode(provider.Business("registered model %s not found", p.model), provider.CodeNotFound)
	}
	switch r.Operation {
	case "mlflow.create_model":
		if m != nil {
			if m.Description == p.desc {
				return noop("already registered")
			}
			return nil, provider.WithCode(provider.Business("model %s is registered with another description", p.model), provider.CodeConflict)
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "mlflow.registered_model", ProviderRef: ref}}
		pl.Statements = []string{"POST registered-models/create " + p.model}
	case "mlflow.set_version_tag":
		v, err := getVersion(ctx, c, p.model, p.version)
		if err != nil {
			return nil, err
		}
		if v == nil {
			return nil, provider.WithCode(provider.Business("%s version %s not found", p.model, p.version), provider.CodeNotFound)
		}
		prev, had := tags(v.Tags)[p.key]
		pl.Facts["previous_value"], pl.Facts["had_tag"] = prev, had
		if had && prev == p.value {
			return noop("tag already set")
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "mlflow.model_version", ProviderRef: ref, Detail: p.key + "=" + p.value}}
		pl.Statements = []string{"POST model-versions/set-tag"}
	case "mlflow.set_alias":
		prev := aliasOf(m, p.alias)
		pl.Facts["previous_version"] = prev
		facts, err := gate(ctx, c, p)
		if err != nil {
			return nil, err
		}
		for k, v := range facts {
			pl.Facts[k] = v
		}
		if prev == p.version {
			return noop("alias already points at version " + p.version)
		}
		detail := p.alias + " -> " + p.version
		if prev != "" {
			detail = p.alias + ": " + prev + " -> " + p.version
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "mlflow.registered_model", ProviderRef: pv.ref(c, params{model: p.model}), Detail: detail}}
		pl.Statements = []string{"POST registered-models/alias " + detail}
	case "mlflow.delete_alias":
		prev := aliasOf(m, p.alias)
		pl.Facts["previous_version"] = prev
		if prev == "" {
			return noop("alias not set")
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "mlflow.registered_model", ProviderRef: ref, Detail: "alias " + p.alias + " (version " + prev + ")"}}
		pl.Statements = []string{"DELETE registered-models/alias " + p.alias}
	}
	return pl, nil
}

func call(ctx context.Context, c *restclient.Client, method, path string, body any) error {
	code, err := c.Do(ctx, method, api+path, body, nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return provider.Business("MLflow answered %d", code)
	}
	return nil
}

// Apply re-checks guards and the gate, then acts.
func (pv *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	p, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	m, err := getModel(ctx, c, p.model)
	if err != nil {
		return nil, err
	}
	if m == nil && r.Operation != "mlflow.create_model" {
		return nil, provider.WithCode(provider.Business("registered model %s not found", p.model), provider.CodeNotFound)
	}
	switch r.Operation {
	case "mlflow.create_model":
		if m != nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"already registered"}}, nil
		}
		if err := call(ctx, c, "POST", "/registered-models/create", map[string]any{"name": p.model, "description": p.desc}); err != nil {
			return nil, err
		}
	case "mlflow.set_version_tag":
		if err := call(ctx, c, "POST", "/model-versions/set-tag", map[string]any{"name": p.model, "version": p.version, "key": p.key, "value": p.value}); err != nil {
			return nil, err
		}
	case "mlflow.set_alias":
		if _, err := gate(ctx, c, p); err != nil {
			return nil, err
		}
		if err := call(ctx, c, "POST", "/registered-models/alias", map[string]any{"name": p.model, "alias": p.alias, "version": p.version}); err != nil {
			return nil, err
		}
	case "mlflow.delete_alias":
		if aliasOf(m, p.alias) == "" {
			return &provider.ApplyResult{Applied: false, Output: []string{"alias not set"}}, nil
		}
		if err := call(ctx, c, "DELETE", "/registered-models/alias", map[string]any{"name": p.model, "alias": p.alias}); err != nil {
			return nil, err
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{r.Operation + " " + p.model}}, nil
}

// Verify reads the registry back.
func (pv *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	p, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	m, err := getModel(ctx, c, p.model)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "mlflow.create_model":
		checks = append(checks, provider.Check{Name: "model registered", Passed: m != nil})
	case "mlflow.set_version_tag":
		v, err := getVersion(ctx, c, p.model, p.version)
		if err != nil {
			return nil, err
		}
		got := ""
		if v != nil {
			got = tags(v.Tags)[p.key]
		}
		checks = append(checks, provider.Check{Name: "tag " + p.key + " is set", Passed: got == p.value, Detail: got})
	case "mlflow.set_alias":
		got := aliasOf(m, p.alias)
		checks = append(checks, provider.Check{Name: fmt.Sprintf("alias %s points at version %s", p.alias, p.version), Passed: got == p.version, Detail: got})
	case "mlflow.delete_alias":
		checks = append(checks, provider.Check{Name: "alias " + p.alias + " is gone", Passed: aliasOf(m, p.alias) == ""})
	}
	out := provider.Verified
	for _, ch := range checks {
		if !ch.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
