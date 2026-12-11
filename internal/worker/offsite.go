package worker

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Offsite copies and recoveries (CAP-BDR-003/004). The worker only ever handles the
// tenant-encrypted artifact; it cannot decrypt it.

func immutableStore(p provider.Provider) (provider.ImmutableStore, error) {
	s, ok := p.(provider.ImmutableStore)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+p.Describe().Name+" cannot hold offsite copies", nil), provider.CodeInvalid)
	}
	return s, nil
}

// spool copies r into a private temporary file and returns it rewound with its size and
// SHA-256 and MD5 digests. The caller removes the file.
func spool(r io.Reader) (*os.File, int64, string, string, error) {
	f, err := os.CreateTemp("", "aeth-offsite-*.aeb")
	if err != nil {
		return nil, 0, "", "", provider.Transient("temporary file", err)
	}
	sh, m5 := sha256.New(), md5.New()
	n, err := io.Copy(io.MultiWriter(f, sh, m5), r)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, 0, "", "", provider.Transient("spool artifact", err)
	}
	return f, n, hex.EncodeToString(sh.Sum(nil)), hex.EncodeToString(m5.Sum(nil)), nil
}

// runBackupCopy fetches the encrypted artifact, checks it against the checksum the control
// plane sends as a trailer, writes it under the requested lock and reads it back.
func (w *Worker) runBackupCopy(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.BackupCopyInput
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
	resp, err := w.artifactRequest(ctx, http.MethodGet, job.ID, nil)
	if err != nil {
		return nil, err
	}
	f, n, sum, md5sum, err := spool(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if want := resp.Trailer.Get("X-Aether-Artifact-Sha256"); want != sum {
		return nil, provider.Transient(fmt.Sprintf("artifact transfer incomplete or altered (got %s, control plane sent %q)", sum, want), nil)
	}
	obj, err := st.PutImmutable(ctx, conn, in.Path, f, n, sum, md5sum, in.Lock)
	if err != nil {
		return nil, err
	}
	rc, err := st.OpenVersion(ctx, conn, in.Path, obj.VersionID)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(h, rc)
	rc.Close()
	if err != nil {
		return nil, provider.Transient("read back copy", err)
	}
	return jobs.BackupCopyResult{Object: obj, Bytes: n, SHA256: sum, ReadBackSHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// runBackupRecover reads a copy's version back, checks it is the copy that was written and
// returns it to the control plane, which decrypts it before accepting it.
func (w *Worker) runBackupRecover(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.BackupCopyInput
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
	obj, err := st.StatVersion(ctx, conn, in.Path, in.VersionID)
	if err != nil {
		return nil, err
	}
	rc, err := st.OpenVersion(ctx, conn, in.Path, in.VersionID)
	if err != nil {
		return nil, err
	}
	f, n, sum, _, err := spool(rc)
	rc.Close()
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if sum != in.SHA256 {
		return nil, provider.Permanent("the offsite copy no longer matches the checksum recorded when it was written", nil)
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
	if stored.SHA256 != sum || stored.Bytes != n {
		return nil, provider.Transient("control plane stored a different artifact", nil)
	}
	return jobs.BackupCopyResult{Object: obj, Bytes: n, SHA256: sum}, nil
}
