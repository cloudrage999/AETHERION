package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// artifactClient has no overall timeout: artifacts can be large, the job context bounds them.
func (w *Worker) artifactClient() *http.Client {
	return &http.Client{Transport: w.HTTP.Transport}
}

func (w *Worker) artifactRequest(ctx context.Context, method, jobID string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(w.Cfg.ControlPlane, "/")+"/worker/v1/jobs/"+jobID+"/backup-artifact", body)
	if err != nil {
		return nil, err
	}
	if w.Cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Cfg.Token)
	}
	req.Header.Set("X-Aether-Worker-ID", w.Cfg.ID)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := w.artifactClient().Do(req)
	if err != nil {
		return nil, provider.Transient("artifact transfer", err)
	}
	if resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		ae := &apiError{resp.StatusCode, string(data)}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			return nil, provider.Transient("artifact transfer", ae)
		}
		return nil, provider.Permanent("artifact transfer refused", ae)
	}
	return resp, nil
}

func backuper(p provider.Provider) (provider.Backuper, error) {
	b, ok := p.(provider.Backuper)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+p.Describe().Name+" does not support backups", nil), provider.CodeInvalid)
	}
	return b, nil
}

// runBackup writes the archive to a private temporary file, then streams it to the control
// plane. The temporary file is removed whatever happens.
func (w *Worker) runBackup(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.BackupInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	b, err := backuper(p)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "aeth-backup-*.tar.gz")
	if err != nil {
		return nil, provider.Transient("temporary file", err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	m, err := b.Backup(ctx, conn, in.Request, io.MultiWriter(f, h))
	if err != nil {
		return nil, err
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, provider.Transient("temporary file", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, provider.Transient("temporary file", err)
	}
	resp, err := w.artifactRequest(ctx, http.MethodPost, job.ID, f)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var stored struct {
		SHA256 string `json:"sha256"`
		Bytes  int64  `json:"bytes"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&stored); err != nil {
		return nil, provider.Transient("artifact receipt", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if stored.SHA256 != sum || stored.Bytes != size {
		return nil, provider.Transient(fmt.Sprintf("control plane stored %d bytes (%s), sent %d bytes (%s)", stored.Bytes, stored.SHA256, size, sum), nil)
	}
	return jobs.BackupResult{Manifest: *m, ArtifactSHA256: sum, ArtifactBytes: size}, nil
}

// runRestore streams the decrypted artifact from the control plane into the provider.
// A scratch restore (restore test) is always dropped afterwards.
func (w *Worker) runRestore(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.RestoreInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	if in.Scratch {
		for _, dst := range in.Request.Schemas {
			if !strings.HasPrefix(path.Base(dst), provider.ScratchPrefix) {
				return nil, provider.Permanent("restore test targets must use the scratch prefix", nil)
			}
		}
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	b, err := backuper(p)
	if err != nil {
		return nil, err
	}
	resp, err := w.artifactRequest(ctx, http.MethodGet, job.ID, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	res, rerr := b.Restore(ctx, conn, in.Request, resp.Body)
	out := jobs.RestoreResult{}
	if in.Scratch {
		// Drop whatever exists, even after a failed restore (the restore is transactional,
		// so normally nothing does). A fresh context lets cleanup run after a timeout.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		out.ScratchDrop = "dropped"
		for _, dst := range in.Request.Schemas {
			if err := b.DropScratch(dctx, conn, dst); err != nil {
				out.ScratchDrop = err.Error()
				w.Log.Warn("scratch schema not dropped", "schema", dst, "err", err)
			}
		}
	}
	if rerr != nil {
		return nil, rerr
	}
	out.Result = *res
	return out, nil
}
