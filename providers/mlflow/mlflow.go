// Package mlflow is the first-party MLflow provider (part of CAP-INT-102). It discovers a
// tracking server's experiments and model registry (registered models, versions with their
// source runs, aliases and tags) and manages the registry through the change pipeline:
// register a model, tag a version, and point an alias such as "champion" at a version,
// optionally gated on a metric of the version's run. It speaks MLflow's REST API 2.0.
package mlflow

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "mlflow"

const api = "/api/2.0/mlflow"

// Provider implements provider.Provider for MLflow.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,254}$`)
	aliasRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,254}$`)
	keyRe   = regexp.MustCompile(`^[A-Za-z0-9_./ -]{1,250}$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if u := provider.StringParam(cn.Config, "user"); u != "" {
		c.User, c.Pass = u, cn.Secret
	} else if cn.Secret != "" {
		c.Bearer = cn.Secret
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	model := provider.ParamSpec{Name: "model", Type: "string", Required: true, Description: "Registered model name"}
	return provider.Capabilities{
		Name: Name, DisplayName: "MLflow", Category: "ai", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"MLflow 3.19 tracking server (SQLite backend, no authentication)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string", Description: "Basic-auth user (MLflow basic auth); empty uses the secret as a bearer token, or no auth without a secret"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional: the basic-auth password or a bearer token.",
		Operations: []provider.OperationSpec{
			{Name: "mlflow.create_model", Title: "Register model", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a registered model with a description.", Rollback: "delete the empty registered model in MLflow",
				Params: []provider.ParamSpec{model, {Name: "description", Type: "string"}}},
			{Name: "mlflow.set_version_tag", Title: "Tag model version", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Sets a tag on a model version; the plan records the previous value.", Rollback: "set the previous value recorded in the plan",
				Undo:   provider.UndoBy("mlflow.set_version_tag", "model", "version", "key", "value=$fact:previous_value"),
				Params: []provider.ParamSpec{model, {Name: "version", Type: "string", Required: true}, {Name: "key", Type: "string", Required: true}, {Name: "value", Type: "string", Required: true}}},
			{Name: "mlflow.set_alias", Title: "Point alias at version", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Points an alias (such as champion) at a version that is READY. With metric and min (or max), the version's source run must have that metric within the bound.",
				Rollback:    "set the alias back to the previous version recorded in the plan",
				Undo:        []provider.Undo{{Operation: "mlflow.set_alias", Params: map[string]any{"model": "$param:model", "alias": "$param:alias", "version": "$fact:previous_version"}}, {Operation: "mlflow.delete_alias", Params: map[string]any{"model": "$param:model", "alias": "$param:alias"}, When: map[string]any{"$fact:previous_version": nil}}},
				Params: []provider.ParamSpec{model, {Name: "alias", Type: "string", Required: true}, {Name: "version", Type: "string", Required: true},
					{Name: "metric", Type: "string", Description: "Gate: a metric of the version's run"}, {Name: "min", Type: "number"}, {Name: "max", Type: "number"}}},
			{Name: "mlflow.delete_alias", Title: "Remove alias", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Removes an alias; versions are untouched.", Rollback: "set the alias to the version recorded in the plan",
				Undo:   provider.UndoBy("mlflow.set_alias", "model", "alias", "version=$fact:previous_version"),
				Params: []provider.ParamSpec{model, {Name: "alias", Type: "string", Required: true}}},
		},
		Limitations: []string{"Changes manage the model registry; runs are read for gates. Training runs (RecordTraining) create runs, log params and metrics and upload model files through the artifact proxy.",
			"Deprecated registry stages are discovered, never changed; aliases are the supported way to promote.",
			"Discovery reads 200 experiments, 200 registered models and 50 versions per model.",
			"KServe is not part of this provider. Tested only against an MLflow 3.19 server without authentication."},
		CatalogIDs: []string{"CAP-INT-102", "CAP-AIC-011"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health checks the server answers and the registry is readable.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", api+"/registered-models/search?max_results=1", nil, nil)
	if err != nil {
		return err
	}
	if code != 200 {
		return provider.WithCode(provider.Business("MLflow answered %d for the model registry", code), provider.CodeUnavailable)
	}
	return nil
}

type kv struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type alias struct {
	Alias   string `json:"alias"`
	Version string `json:"version"`
}

type modelVersion struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Status       string   `json:"status"`
	CurrentStage string   `json:"current_stage"`
	RunID        string   `json:"run_id"`
	Source       string   `json:"source"`
	Created      int64    `json:"creation_timestamp"`
	Tags         []kv     `json:"tags"`
	Aliases      []string `json:"aliases"`
}

type registeredModel struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Updated     int64   `json:"last_updated_timestamp"`
	Aliases     []alias `json:"aliases"`
	Tags        []kv    `json:"tags"`
}

func getModel(ctx context.Context, c *restclient.Client, name string) (*registeredModel, error) {
	var out struct {
		Model *registeredModel `json:"registered_model"`
	}
	code, err := c.Do(ctx, "GET", api+"/registered-models/get?name="+url.QueryEscape(name), nil, &out)
	if code == 404 || (err != nil && strings.Contains(err.Error(), "RESOURCE_DOES_NOT_EXIST")) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return out.Model, nil
}

func getVersion(ctx context.Context, c *restclient.Client, name, version string) (*modelVersion, error) {
	var out struct {
		Version *modelVersion `json:"model_version"`
	}
	code, err := c.Do(ctx, "GET", api+"/model-versions/get?name="+url.QueryEscape(name)+"&version="+url.QueryEscape(version), nil, &out)
	if code == 404 || (err != nil && strings.Contains(err.Error(), "RESOURCE_DOES_NOT_EXIST")) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return out.Version, nil
}

func versions(ctx context.Context, c *restclient.Client, name string) ([]modelVersion, error) {
	var out struct {
		Versions []modelVersion `json:"model_versions"`
	}
	filter := "name='" + strings.ReplaceAll(name, "'", "\\'") + "'"
	if _, err := c.Do(ctx, "GET", api+"/model-versions/search?max_results=50&filter="+url.QueryEscape(filter), nil, &out); err != nil {
		return nil, err
	}
	sort.Slice(out.Versions, func(i, j int) bool {
		a, _ := strconv.Atoi(out.Versions[i].Version)
		b, _ := strconv.Atoi(out.Versions[j].Version)
		return a > b
	})
	return out.Versions, nil
}

func tags(t []kv) map[string]string {
	m := map[string]string{}
	for _, x := range t {
		m[x.Key] = x.Value
	}
	return m
}

func ms(t int64) string { return time.UnixMilli(t).UTC().Format(time.RFC3339) }

// Discover reads experiments and the model registry.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "mlflow://" + u.Host + u.Path
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"artifacts", "runs (except the source runs of model versions)", "traces"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "mlflow.server", Name: u.Host, ProviderRef: root, ObservedState: map[string]any{"reachable": true}})
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	var exps struct {
		Experiments []struct {
			ID        string `json:"experiment_id"`
			Name      string `json:"name"`
			Lifecycle string `json:"lifecycle_stage"`
			Updated   int64  `json:"last_update_time"`
			Location  string `json:"artifact_location"`
			Tags      []kv   `json:"tags"`
		} `json:"experiments"`
		Next string `json:"next_page_token"`
	}
	if _, err := c.Do(ctx, "POST", api+"/experiments/search", map[string]any{"max_results": 200, "view_type": "ALL"}, &exps); err != nil {
		return nil, err
	}
	if exps.Next != "" {
		o.NotRead("experiments discovered for the first 200 only", provider.Scope{Type: "mlflow.experiment"})
	}
	for _, e := range exps.Experiments {
		ref := root + "/experiment/" + e.ID
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "mlflow.experiment", Name: e.Name, ProviderRef: ref,
			Attrs: map[string]any{"id": e.ID, "artifact_location": e.Location, "tags": tags(e.Tags)}, ObservedState: map[string]any{"lifecycle": e.Lifecycle, "updated_at": ms(e.Updated)}})
		rel(root, ref, "contains")
	}
	var models struct {
		Models []registeredModel `json:"registered_models"`
		Next   string            `json:"next_page_token"`
	}
	if _, err := c.Do(ctx, "GET", api+"/registered-models/search?max_results=200", nil, &models); err != nil {
		return nil, err
	}
	if models.Next != "" {
		o.NotRead("registered models discovered for the first 200 only", provider.Scope{Type: "mlflow.registered_model"}, provider.Scope{Type: "mlflow.model_version"})
	}
	for _, m := range models.Models {
		mref := root + "/model/" + m.Name
		al := map[string]any{}
		for _, a := range m.Aliases {
			al[a.Alias] = a.Version
		}
		vs, err := versions(ctx, c, m.Name)
		if err != nil {
			o.NotRead("versions of "+m.Name+" not readable", provider.Scope{Under: mref + "/version/"})
		} else if len(vs) == 50 {
			o.NotRead("versions of "+m.Name+" discovered for the first 50 only", provider.Scope{Under: mref + "/version/"})
		}
		latest := ""
		if len(vs) > 0 {
			latest = vs[0].Version
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "mlflow.registered_model", Name: m.Name, ProviderRef: mref,
			Attrs: map[string]any{"description": m.Description, "tags": tags(m.Tags)}, ObservedState: map[string]any{"aliases": al, "latest_version": latest, "version_count": len(vs), "updated_at": ms(m.Updated)}})
		rel(root, mref, "contains")
		for _, v := range vs {
			vref := mref + "/version/" + v.Version
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "mlflow.model_version", Name: m.Name + " v" + v.Version, ProviderRef: vref,
				Attrs:         map[string]any{"model": m.Name, "version": v.Version, "run_id": v.RunID, "source": v.Source, "tags": tags(v.Tags), "created_at": ms(v.Created)},
				ObservedState: map[string]any{"status": v.Status, "stage": v.CurrentStage, "aliases": v.Aliases}})
			rel(mref, vref, "contains")
		}
	}
	return o, nil
}

// runMetric reads the latest value of a metric of a run.
func runMetric(ctx context.Context, c *restclient.Client, runID, metric string) (float64, bool, error) {
	var out struct {
		Run struct {
			Data struct {
				Metrics []struct {
					Key   string  `json:"key"`
					Value float64 `json:"value"`
				} `json:"metrics"`
			} `json:"data"`
		} `json:"run"`
	}
	code, err := c.Do(ctx, "GET", api+"/runs/get?run_id="+url.QueryEscape(runID), nil, &out)
	if err != nil || code == 404 {
		return 0, false, err
	}
	for _, m := range out.Run.Data.Metrics {
		if m.Key == metric {
			return m.Value, true, nil
		}
	}
	return 0, false, nil
}

func fmtf(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }
