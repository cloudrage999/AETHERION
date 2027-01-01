package worker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"path"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	gitprov "github.com/aetherion/aetherion/providers/git"
)

// runTraining exports one commit, runs the training command in the build sandbox (no network,
// no credentials), reads metrics.json and the model directory from its output, decides the
// gate and records the run in the tracker, registering the model only when the gate passes
// (CAP-AIC-011, CAP-AIC-012). The tracker connection's credentials never enter the sandbox.
func (w *Worker) runTraining(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.TrainingInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	_, gc, err := w.connectionAs(ctx, job, in.Git, "")
	if err != nil {
		return nil, err
	}
	bp, bc, err := w.connectionAs(ctx, job, in.Builder, "builder")
	if err != nil {
		return nil, err
	}
	b, ok := bp.(provider.Builder)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Builder.Provider+" cannot run sandboxed builds", nil), provider.CodeInvalid)
	}
	tp, tc, err := w.connectionAs(ctx, job, in.Tracker, "tracker")
	if err != nil {
		return nil, err
	}
	tracker, ok := tp.(provider.TrainingTracker)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Tracker.Provider+" cannot record training runs", nil), provider.CodeInvalid)
	}
	src, err := gitprov.Export(ctx, gc, in.Repository, in.Ref)
	if err != nil {
		return nil, err
	}
	env := map[string]string{"AETH_TRAIN_DIR": path.Join("/work/src", in.Path), "AETH_OUTPUT_DIR": "/work/out"}
	for k, v := range in.Params {
		env["AETH_PARAM_"+strings.ToUpper(k)] = v
	}
	cmd := append([]string{"/bin/sh", "-c", `cd "$AETH_TRAIN_DIR" && mkdir -p "$AETH_OUTPUT_DIR/model" && exec "$@"`, "aeth-train"}, in.Command...)
	start := time.Now()
	res, err := b.Build(ctx, bc, provider.BuildRequest{Image: in.Image, Command: cmd, Env: env, Source: src.Tar, OutputDir: "out",
		Timeout: time.Duration(in.TimeoutS) * time.Second, MemoryMB: in.MemoryMB, CPUs: in.CPUs, Pids: 512, MaxOutput: jobs.MaxTrainingOutputBytes})
	if err != nil {
		return nil, err
	}
	out := jobs.TrainingResult{Commit: src.Commit, ExitCode: res.ExitCode, TimedOut: res.TimedOut, OOMKilled: res.OOMKilled, Log: res.Log,
		ImageDigest: res.ImageDigest, DurationMS: res.DurationMS, Sandbox: res.Sandbox, Metrics: map[string]float64{}}
	ok = !res.TimedOut && !res.OOMKilled && res.ExitCode == 0
	files := map[string][]byte{}
	if ok {
		var perr string
		out.Metrics, files, perr = trainingOutput(res.Output)
		if perr != "" {
			out.OutputError, ok = perr, false
		}
		for _, f := range files {
			out.ModelBytes += int64(len(f))
		}
		out.ModelFiles = len(files)
	}
	register := ""
	if ok {
		out.Gate = jobs.EvaluateGate(in.Gate, out.Metrics)
		if out.Gate.Passed {
			register = in.RegisterModel
		}
	}
	params := map[string]string{}
	for k, v := range in.Params {
		params[k] = v
	}
	rec, err := tracker.RecordTraining(ctx, tc, provider.TrainingRecord{Experiment: in.Experiment, RunName: in.Name, Params: params, Metrics: out.Metrics,
		Tags: map[string]string{"aetherion.training_run": in.TrainingID, "aetherion.commit": src.Commit, "aetherion.repository": in.Repository,
			"aetherion.image_digest": res.ImageDigest, "mlflow.source.git.commit": src.Commit},
		Succeeded: ok, StartMS: start.UnixMilli(), EndMS: time.Now().UnixMilli(), Files: files, RegisterModel: register})
	if err != nil {
		return nil, err
	}
	out.ExperimentID, out.TrackerRunID, out.ArtifactURI, out.ModelVersion, out.VersionState = rec.ExperimentID, rec.RunID, rec.ArtifactURI, rec.ModelVersion, rec.VersionState
	return out, nil
}

// trainingOutput reads the sandbox output: out/metrics.json ({"metrics": {"name": number}})
// and the regular files under out/model/.
func trainingOutput(raw []byte) (map[string]float64, map[string][]byte, string) {
	metrics := map[string]float64{}
	files := map[string][]byte{}
	found := false
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, "unreadable output archive"
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		var buf bytes.Buffer
		if _, err := io.CopyN(&buf, tr, h.Size); err != nil {
			return nil, nil, "unreadable output archive"
		}
		switch {
		case name == "out/metrics.json":
			if h.Size > 1<<20 {
				return nil, nil, "metrics.json is larger than 1 MiB"
			}
			var doc struct {
				Metrics map[string]float64 `json:"metrics"`
			}
			if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
				return nil, nil, "metrics.json is not {\"metrics\": {\"name\": number}}"
			}
			if len(doc.Metrics) > 200 {
				return nil, nil, "metrics.json has more than 200 metrics"
			}
			for k, v := range doc.Metrics {
				if len(k) == 0 || len(k) > 250 || strings.ContainsAny(k, "\n\r") || math.IsNaN(v) || math.IsInf(v, 0) {
					return nil, nil, "metrics.json has an invalid metric " + k
				}
				metrics[k] = v
			}
			found = true
		case strings.HasPrefix(name, "out/model/"):
			rel := strings.TrimPrefix(name, "out/model/")
			if rel == "" || strings.HasPrefix(rel, "..") || len(files) >= 1000 {
				return nil, nil, "too many or invalid model files"
			}
			files[rel] = buf.Bytes()
		}
	}
	if !found {
		return nil, nil, "the training command wrote no metrics.json to $AETH_OUTPUT_DIR"
	}
	return metrics, files, ""
}
