package mlflow

import (
	"context"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// RecordTraining records a sandbox training run (CAP-AIC-011): it finds or creates the
// experiment, creates a run tagged with the platform's identifiers, logs params and metrics,
// uploads the model files through the server's artifact proxy, closes the run, and on request
// registers the files as a new model version and waits until the version is READY.
func (p *Provider) RecordTraining(ctx context.Context, cn provider.Connection, r provider.TrainingRecord) (*provider.TrainingRecorded, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	if !keyRe.MatchString(r.Experiment) {
		return nil, provider.Business("invalid experiment name")
	}
	if r.RegisterModel != "" && !modelRe.MatchString(r.RegisterModel) {
		return nil, provider.Business("invalid model name")
	}
	out := &provider.TrainingRecorded{}
	var got struct {
		Experiment struct {
			ID             string `json:"experiment_id"`
			LifecycleStage string `json:"lifecycle_stage"`
		} `json:"experiment"`
	}
	code, err := c.Do(ctx, "GET", api+"/experiments/get-by-name?experiment_name="+url.QueryEscape(r.Experiment), nil, &got)
	if err != nil && !strings.Contains(err.Error(), "RESOURCE_DOES_NOT_EXIST") {
		return nil, err
	}
	if code == 200 && got.Experiment.ID != "" {
		if got.Experiment.LifecycleStage != "active" {
			return nil, provider.Business("experiment %s is deleted in MLflow", r.Experiment)
		}
		out.ExperimentID = got.Experiment.ID
	} else {
		var created struct {
			ID string `json:"experiment_id"`
		}
		if _, err := c.Do(ctx, "POST", api+"/experiments/create", map[string]any{"name": r.Experiment}, &created); err != nil {
			return nil, err
		}
		out.ExperimentID = created.ID
	}
	tags := []kv{}
	for _, k := range sortedKeys(r.Tags) {
		tags = append(tags, kv{k, r.Tags[k]})
	}
	var run struct {
		Run struct {
			Info struct {
				RunID       string `json:"run_id"`
				ArtifactURI string `json:"artifact_uri"`
			} `json:"info"`
		} `json:"run"`
	}
	if _, err := c.Do(ctx, "POST", api+"/runs/create", map[string]any{"experiment_id": out.ExperimentID, "run_name": r.RunName,
		"start_time": r.StartMS, "tags": tags}, &run); err != nil {
		return nil, err
	}
	out.RunID, out.ArtifactURI = run.Run.Info.RunID, run.Run.Info.ArtifactURI
	params := []kv{}
	for _, k := range sortedKeys(r.Params) {
		params = append(params, kv{k, r.Params[k]})
	}
	metrics := []map[string]any{}
	mk := make([]string, 0, len(r.Metrics))
	for k := range r.Metrics {
		mk = append(mk, k)
	}
	sort.Strings(mk)
	for _, k := range mk {
		metrics = append(metrics, map[string]any{"key": k, "value": r.Metrics[k], "timestamp": r.EndMS, "step": 0})
	}
	if _, err := c.Do(ctx, "POST", api+"/runs/log-batch", map[string]any{"run_id": out.RunID, "params": params, "metrics": metrics}, nil); err != nil {
		return nil, err
	}
	if len(r.Files) > 0 {
		root, ok := strings.CutPrefix(out.ArtifactURI, "mlflow-artifacts:/")
		if !ok {
			return nil, provider.Business("the run's artifact store is %q; uploads need the tracking server's artifact proxy (mlflow server --serve-artifacts)", out.ArtifactURI)
		}
		names := make([]string, 0, len(r.Files))
		for n := range r.Files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			clean := path.Clean(n)
			if path.IsAbs(clean) || strings.HasPrefix(clean, "..") {
				return nil, provider.Business("model file %q escapes the model directory", n)
			}
			segs := strings.Split(strings.TrimPrefix(root, "/")+"/model/"+clean, "/")
			for i := range segs {
				segs[i] = url.PathEscape(segs[i])
			}
			if _, _, err := c.Raw(ctx, "PUT", "/api/2.0/mlflow-artifacts/artifacts/"+strings.Join(segs, "/"), r.Files[n], "application/octet-stream"); err != nil {
				return nil, err
			}
			out.FilesUpload++
		}
	}
	status := "FINISHED"
	if !r.Succeeded {
		status = "FAILED"
	}
	if _, err := c.Do(ctx, "POST", api+"/runs/update", map[string]any{"run_id": out.RunID, "status": status, "end_time": r.EndMS}, nil); err != nil {
		return nil, err
	}
	if r.RegisterModel == "" || !r.Succeeded {
		return out, nil
	}
	if out.FilesUpload == 0 {
		return nil, provider.Business("the run produced no model files to register")
	}
	if m, err := getModel(ctx, c, r.RegisterModel); err != nil {
		return nil, err
	} else if m == nil {
		if _, err := c.Do(ctx, "POST", api+"/registered-models/create", map[string]any{"name": r.RegisterModel,
			"description": "Registered by AETHERION training runs."}, nil); err != nil {
			return nil, err
		}
	}
	var mv struct {
		ModelVersion modelVersion `json:"model_version"`
	}
	if _, err := c.Do(ctx, "POST", api+"/model-versions/create", map[string]any{"name": r.RegisterModel, "source": out.ArtifactURI + "/model", "run_id": out.RunID,
		"tags": []kv{{"aetherion.training_run", r.Tags["aetherion.training_run"]}}}, &mv); err != nil {
		return nil, err
	}
	out.ModelVersion, out.VersionState = mv.ModelVersion.Version, mv.ModelVersion.Status
	for i := 0; i < 60 && out.VersionState == "PENDING_REGISTRATION"; i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		v, err := getVersion(ctx, c, r.RegisterModel, out.ModelVersion)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out.VersionState = v.Status
		}
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
