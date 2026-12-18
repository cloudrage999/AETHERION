package worker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/jobs/analyze"
	"github.com/aetherion/aetherion/pkg/provider"
)

// runAnalysis reads the inputs from a file store, then runs DuckDB over them in the build
// sandbox. The file store credential never reaches the sandbox, and the sandbox has no network.
func (w *Worker) runAnalysis(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.AnalysisInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	sp, sc, err := w.connectionAs(ctx, job, in.Source, "")
	if err != nil {
		return nil, err
	}
	fs, ok := sp.(provider.FileStore)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Source.Provider+" is not a file store", nil), provider.CodeInvalid)
	}
	bp, bc, err := w.connectionAs(ctx, job, in.Builder, "builder")
	if err != nil {
		return nil, err
	}
	b, ok := bp.(provider.Builder)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Builder.Provider+" cannot run sandboxed builds", nil), provider.CodeInvalid)
	}
	sess, err := fs.OpenFiles(ctx, sc)
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	var src bytes.Buffer
	tw := tar.NewWriter(&src)
	add := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	type manifestInput struct {
		jobs.AnalysisInputFile
		File string `json:"file"`
	}
	manifest := struct {
		Inputs   []manifestInput `json:"inputs"`
		SQL      string          `json:"sql"`
		MaxRows  int             `json:"max_rows"`
		MemoryMB int             `json:"memory_mb"`
		Threads  int             `json:"threads"`
	}{SQL: in.SQL, MaxRows: in.MaxRows, MemoryMB: in.MemoryMB * 3 / 4, Threads: 2}
	// An explicit directory entry, so the sandbox user owns inputs/ and the runner can remove
	// each file once it is loaded.
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "inputs/", Mode: 0o755, ModTime: time.Now()}); err != nil {
		return nil, err
	}
	var total int64
	for _, f := range in.Inputs {
		p, err := provider.CleanFilePath(f.Path)
		if err != nil {
			return nil, err
		}
		rc, err := sess.Open(ctx, p, 0)
		if err != nil {
			return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("input %s: cannot read %s", f.Name, p), err), provider.CodeInvalid)
		}
		data, err := io.ReadAll(io.LimitReader(rc, in.MaxInputBytes-total+1))
		rc.Close()
		if err != nil {
			return nil, provider.Transient("read input "+f.Name, err)
		}
		total += int64(len(data))
		if total > in.MaxInputBytes {
			return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("inputs are larger than %d bytes", in.MaxInputBytes), nil), provider.CodeInvalid)
		}
		file := "inputs/" + f.Name + "." + f.Format
		if err := add(file, data); err != nil {
			return nil, err
		}
		manifest.Inputs = append(manifest.Inputs, manifestInput{AnalysisInputFile: f, File: file})
	}
	mb, _ := json.Marshal(manifest)
	if err := add("manifest.json", mb); err != nil {
		return nil, err
	}
	if err := add("analyze.py", analyze.Script); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	res, err := b.Build(ctx, bc, provider.BuildRequest{Image: in.Image, Command: []string{"python3", "-I", "/work/src/analyze.py"}, Source: src.Bytes(), OutputDir: "out",
		Timeout: time.Duration(in.TimeoutS) * time.Second, MemoryMB: in.MemoryMB, CPUs: 2, Pids: 256, MaxOutput: jobs.MaxAnalysisResultBytes + 1<<20})
	if err != nil {
		return nil, err
	}
	out := jobs.AnalysisResult{ExitCode: res.ExitCode, TimedOut: res.TimedOut, OOMKilled: res.OOMKilled, Log: res.Log, ImageDigest: res.ImageDigest,
		DurationMS: res.DurationMS, Sandbox: res.Sandbox, InputBytes: total}
	tr := tar.NewReader(bytes.NewReader(res.Output))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if strings.TrimPrefix(h.Name, "out/") == "result.json" && h.Typeflag == tar.TypeReg && h.Size <= jobs.MaxAnalysisResultBytes {
			data, _ := io.ReadAll(tr)
			if json.Valid(data) {
				out.Result = data
			}
		}
	}
	return out, nil
}
