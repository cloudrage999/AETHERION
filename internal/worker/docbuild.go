package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	gitprov "github.com/aetherion/aetherion/providers/git"
)

// runDocBuild exports one commit, builds its documentation in the sandbox and uploads the site.
// The builder connection never sees the Git credentials; the sandbox gets neither.
func (w *Worker) runDocBuild(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.DocBuildInput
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
	src, err := gitprov.Export(ctx, gc, in.Repository, in.Ref)
	if err != nil {
		return nil, err
	}
	cmd := jobs.DocCommand(in.Tool, in.Path)
	if cmd == nil {
		cmd = jobs.ToolchainCommand(in.Tool, in.Path)
	}
	if cmd == nil {
		return nil, provider.Permanent("unknown tool "+in.Tool, nil)
	}
	res, err := b.Build(ctx, bc, provider.BuildRequest{Image: in.Image, Command: cmd, Source: src.Tar, OutputDir: "out",
		Timeout: time.Duration(in.TimeoutS) * time.Second, MemoryMB: in.MemoryMB, CPUs: 2, Pids: 512, MaxOutput: jobs.MaxDocArtifactBytes})
	if err != nil {
		return nil, err
	}
	out := jobs.DocBuildResult{Commit: src.Commit, SourceFiles: src.Files, SourceSkipped: src.Skipped, ExitCode: res.ExitCode, TimedOut: res.TimedOut,
		OOMKilled: res.OOMKilled, Log: res.Log, LogTruncated: res.LogTruncate, ImageDigest: res.ImageDigest, DurationMS: res.DurationMS, Sandbox: res.Sandbox}
	if res.TimedOut || res.OOMKilled || res.ExitCode != 0 || len(res.Output) == 0 {
		return out, nil
	}
	gz, files, err := site(res.Output)
	if err != nil {
		return nil, provider.Permanent("build output", err)
	}
	out.OutputFiles = files
	if files == 0 {
		return out, nil
	}
	sum := sha256.Sum256(gz)
	out.ArtifactSHA256, out.ArtifactBytes = hex.EncodeToString(sum[:]), int64(len(gz))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.Cfg.ControlPlane, "/")+"/worker/v1/jobs/"+job.ID+"/build-artifact", bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	if w.Cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Cfg.Token)
	}
	req.Header.Set("X-Aether-Worker-ID", w.Cfg.ID)
	req.Header.Set("Content-Type", "application/gzip")
	resp, err := w.artifactClient().Do(req)
	if err != nil {
		return nil, provider.Transient("artifact transfer", err)
	}
	defer resp.Body.Close()
	var stored struct {
		SHA256 string `json:"sha256"`
		Bytes  int64  `json:"bytes"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		ae := &apiError{resp.StatusCode, string(body)}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			return nil, provider.Transient("artifact transfer", ae)
		}
		return nil, provider.Permanent("artifact transfer refused", ae)
	}
	if err := json.Unmarshal(body, &stored); err != nil || stored.SHA256 != out.ArtifactSHA256 || stored.Bytes != out.ArtifactBytes {
		return nil, provider.Transient(fmt.Sprintf("control plane stored %d bytes (%s), sent %d bytes (%s)", stored.Bytes, stored.SHA256, out.ArtifactBytes, out.ArtifactSHA256), nil)
	}
	return out, nil
}

// site re-packs the sandbox's output (a tar of /work/out) as a gzip tar of regular files and
// directories under html/, counting the files.
func site(raw []byte) ([]byte, int, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	tr := tar.NewReader(bytes.NewReader(raw))
	files := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		name := strings.TrimPrefix(h.Name, "out/")
		if name == "out" || name == "" || strings.Contains(name, "..") {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755, ModTime: h.ModTime}); err != nil {
				return nil, 0, err
			}
		case tar.TypeReg:
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: h.Size, ModTime: h.ModTime}); err != nil {
				return nil, 0, err
			}
			if _, err := io.CopyN(tw, tr, h.Size); err != nil {
				return nil, 0, err
			}
			files++
		}
	}
	if err := tw.Close(); err != nil {
		return nil, 0, err
	}
	if err := gw.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), files, nil
}
