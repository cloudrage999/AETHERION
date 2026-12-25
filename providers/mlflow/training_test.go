package mlflow

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveTrainingRecord records a training run on a live MLflow server with the artifact
// proxy: a new experiment, params, metrics and tags, model files downloaded back byte for
// byte, a READY model version whose source is the run's model directory, and a failed run that
// is recorded but not registered.
func TestLiveTrainingRecord(t *testing.T) {
	base := providertest.Env(t, "AETHER_TEST_MLFLOW", "scripts/test-targets.sh mlflow")
	p := New()
	conn := provider.Connection{ID: "mlflow", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	id := fmt.Sprint(time.Now().UnixNano() % 1e6)
	now := time.Now().UnixMilli()
	rec := provider.TrainingRecord{Experiment: "churn-" + id, RunName: "train-1", Params: map[string]string{"lr": "0.1", "epochs": "20"},
		Metrics: map[string]float64{"rmse": 0.42, "r2": 0.91}, Tags: map[string]string{"aetherion.training_run": "tr-" + id, "aetherion.commit": "abc123"},
		Succeeded: true, StartMS: now - 1000, EndMS: now, RegisterModel: "churn-" + id,
		Files: map[string][]byte{"model.json": []byte(`{"w":[1.5,-2]}`), "MLmodel": []byte("flavors: {}\n"), "sub dir/notes.txt": []byte("hello")}}
	out, err := p.RecordTraining(ctx, conn, rec)
	if err != nil {
		t.Fatal(err)
	}
	if out.RunID == "" || out.FilesUpload != 3 || out.ModelVersion != "1" || out.VersionState != "READY" {
		t.Fatalf("recorded: %+v", out)
	}
	run := getJSON(t, base, "/runs/get?run_id="+out.RunID)["run"].(map[string]any)
	info, data := run["info"].(map[string]any), run["data"].(map[string]any)
	if info["status"] != "FINISHED" || info["run_name"] != "train-1" || fmt.Sprint(data["metrics"]) == "" {
		t.Fatalf("run: %v", run)
	}
	found := map[string]any{}
	for _, m := range data["metrics"].([]any) {
		found[m.(map[string]any)["key"].(string)] = m.(map[string]any)["value"]
	}
	for _, x := range data["params"].([]any) {
		found["param:"+x.(map[string]any)["key"].(string)] = x.(map[string]any)["value"]
	}
	for _, x := range data["tags"].([]any) {
		found["tag:"+x.(map[string]any)["key"].(string)] = x.(map[string]any)["value"]
	}
	if found["rmse"] != 0.42 || found["r2"] != 0.91 || found["param:lr"] != "0.1" || found["tag:aetherion.training_run"] != "tr-"+id {
		t.Fatalf("logged: %v", found)
	}
	// The files come back unchanged through the artifact proxy.
	res, err := http.Get(base + "/get-artifact?path=model/sub%20dir/notes.txt&run_uuid=" + out.RunID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "hello" {
		t.Fatalf("artifact: %d %q", res.StatusCode, b)
	}
	mv := getJSON(t, base, "/model-versions/get?name="+rec.RegisterModel+"&version=1")["model_version"].(map[string]any)
	if mv["run_id"] != out.RunID || mv["source"] != out.ArtifactURI+"/model" {
		t.Fatalf("version: %v", mv)
	}
	// Same experiment again: reused. A failed run is recorded and never registered.
	rec.Succeeded, rec.RunName = false, "train-2"
	out2, err := p.RecordTraining(ctx, conn, rec)
	if err != nil || out2.ExperimentID != out.ExperimentID || out2.ModelVersion != "" {
		t.Fatalf("failed run: %+v %v", out2, err)
	}
	if st := getJSON(t, base, "/runs/get?run_id="+out2.RunID)["run"].(map[string]any)["info"].(map[string]any)["status"]; st != "FAILED" {
		t.Fatalf("failed run status: %v", st)
	}
	rec.Files = map[string][]byte{"../escape": []byte("x")}
	rec.Succeeded = true
	if _, err := p.RecordTraining(ctx, conn, rec); err == nil {
		t.Fatal("a path that escapes the model directory must be refused")
	}
}

func getJSON(t *testing.T, base, path string) map[string]any {
	t.Helper()
	resp, err := http.Get(base + "/api/2.0/mlflow" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d %v", path, resp.StatusCode, out)
	}
	return out
}
