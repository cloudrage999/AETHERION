package mlflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		op string
		p  map[string]any
	}{
		{"mlflow.set_alias", map[string]any{"model": "m", "alias": "latest", "version": "1"}},
		{"mlflow.set_alias", map[string]any{"model": "m", "alias": "champion", "version": "one"}},
		{"mlflow.set_alias", map[string]any{"model": "m", "alias": "champion", "version": "1", "min": 0.9}},
		{"mlflow.set_version_tag", map[string]any{"model": "m", "version": "1", "key": "", "value": "x"}},
		{"mlflow.create_model", map[string]any{"model": "../m"}},
	} {
		if _, err := parse(provider.ChangeRequest{Operation: c.op, Params: c.p}); err == nil {
			t.Fatalf("accepted %v", c)
		}
	}
}

func rest(t *testing.T, base, path string, body any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(base+"/api/2.0/mlflow"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d %v", path, resp.StatusCode, out)
	}
	return out
}

// TestLiveMLflow runs against an MLflow 3.19 tracking server: a model registered through the
// change pipeline, versions from real runs, an alias moved only when the version's run passes
// a metric gate (with the previous version in the plan), a version tag, alias removal, and
// discovery of experiments, models and versions.
func TestLiveMLflow(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_MLFLOW", "scripts/test-targets.sh mlflow")
	conn := provider.Connection{ID: "mlflow", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(time.Now().UnixNano() % 1e6)
	model := "fraud-" + id
	exp := rest(t, base, "/experiments/create", map[string]any{"name": "fraud-training-" + id})["experiment_id"].(string)
	run := func(acc float64) string {
		r := rest(t, base, "/runs/create", map[string]any{"experiment_id": exp, "start_time": time.Now().UnixMilli()})["run"].(map[string]any)["info"].(map[string]any)["run_id"].(string)
		rest(t, base, "/runs/log-metric", map[string]any{"run_id": r, "key": "accuracy", "value": acc, "timestamp": time.Now().UnixMilli(), "step": 0})
		rest(t, base, "/runs/update", map[string]any{"run_id": r, "status": "FINISHED", "end_time": time.Now().UnixMilli()})
		return r
	}
	providertest.Refused(t, p, conn, "mlflow.set_alias", map[string]any{"model": model, "alias": "champion", "version": "1"}) // no model yet
	providertest.Cycle(t, p, conn, "mlflow.create_model", map[string]any{"model": model, "description": "fraud scoring"}, provider.Verified)
	for _, acc := range []float64{0.85, 0.70, 0.91} {
		r := run(acc)
		rest(t, base, "/model-versions/create", map[string]any{"name": model, "source": "runs:/" + r + "/model", "run_id": r})
	}
	gate := map[string]any{"model": model, "alias": "champion", "metric": "accuracy", "min": 0.8}
	with := func(v string) map[string]any {
		m := map[string]any{}
		for k, x := range gate {
			m[k] = x
		}
		m["version"] = v
		return m
	}
	providertest.Cycle(t, p, conn, "mlflow.set_alias", with("1"), provider.Verified)
	providertest.Refused(t, p, conn, "mlflow.set_alias", with("2")) // accuracy 0.70 fails the gate
	providertest.Refused(t, p, conn, "mlflow.set_alias", with("9")) // no such version
	pl, _ := providertest.Cycle(t, p, conn, "mlflow.set_alias", with("3"), provider.Verified)
	if pl.Facts["previous_version"] != "1" || pl.Facts["metric_value"] != 0.91 {
		t.Fatalf("plan facts: %v", pl.Facts)
	}
	if pl := providertest.Plan(t, p, conn, "mlflow.set_alias", with("3")); !pl.Noop {
		t.Fatal("same alias target is a noop")
	}
	providertest.Cycle(t, p, conn, "mlflow.set_version_tag", map[string]any{"model": model, "version": "3", "key": "approved_by", "value": "risk-team"}, provider.Verified)
	providertest.Cycle(t, p, conn, "mlflow.set_alias", map[string]any{"model": model, "alias": "challenger", "version": "2"}, provider.Verified) // no gate
	obs, n := providertest.Discover(t, p, conn)
	if n["mlflow.server"] != 1 || n["mlflow.experiment"] < 1 || n["mlflow.registered_model"] < 1 || n["mlflow.model_version"] < 3 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "mlflow.registered_model" && e.Name == model {
			al := e.ObservedState["aliases"].(map[string]any)
			if al["champion"] != "3" || al["challenger"] != "2" || e.ObservedState["latest_version"] != "3" {
				t.Fatalf("model: %+v", e)
			}
		}
	}
	providertest.Cycle(t, p, conn, "mlflow.delete_alias", map[string]any{"model": model, "alias": "challenger"}, provider.Verified)
}
