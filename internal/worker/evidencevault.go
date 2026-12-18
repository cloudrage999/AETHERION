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
	"strings"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Evidence vault copies (CAP-XPR-008): the worker writes an evidence bundle to the customer's
// object store under lock and reads it back; verification re-reads a stored version.

func (w *Worker) runEvidenceVault(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.EvidenceVaultInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	st, err := immutableStore(p)
	if err != nil {
		return nil, err
	}
	res := jobs.EvidenceVaultResult{}
	if job.Kind == jobs.KindEvidenceVaultCopy {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(w.Cfg.ControlPlane, "/")+"/worker/v1/jobs/"+job.ID+"/evidence-blob", nil)
		if err != nil {
			return nil, err
		}
		if w.Cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+w.Cfg.Token)
		}
		req.Header.Set("X-Aether-Worker-ID", w.Cfg.ID)
		resp, err := w.artifactClient().Do(req)
		if err != nil {
			return nil, provider.Transient("evidence transfer", err)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return nil, provider.Permanent(fmt.Sprintf("evidence transfer refused (%d)", resp.StatusCode), nil)
		}
		f, n, sum, md5sum, err := spool(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		defer f.Close()
		if sum != in.SHA256 {
			return nil, provider.Transient("evidence transfer altered or incomplete", nil)
		}
		if res.Object, err = st.PutImmutable(ctx, conn, in.Path, f, n, sum, md5sum, in.Lock); err != nil {
			return nil, err
		}
		res.Bytes = n
	} else {
		if res.Object, err = st.StatVersion(ctx, conn, in.Path, in.VersionID); err != nil {
			return nil, err
		}
	}
	rc, err := st.OpenVersion(ctx, conn, in.Path, res.Object.VersionID)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, rc)
	rc.Close()
	if err != nil {
		return nil, provider.Transient("read back", err)
	}
	if res.Bytes == 0 {
		res.Bytes = n
	}
	res.ReadBackSHA256 = hex.EncodeToString(h.Sum(nil))
	return res, nil
}
