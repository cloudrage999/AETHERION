package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// runDatasetSnapshot fingerprints a dataset (CAP-AIC-010): a table through the provider, a
// file tree by reading and hashing every file through the connection's file session.
func (w *Worker) runDatasetSnapshot(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.DatasetInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	switch in.Kind {
	case "table":
		tf, ok := p.(provider.TableFingerprinter)
		if !ok {
			return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot fingerprint tables", nil), provider.CodeInvalid)
		}
		return tf.FingerprintTable(ctx, conn, in.Database, in.Schema, in.Table)
	case "files":
		fs, ok := p.(provider.FileStore)
		if !ok {
			return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" has no file access", nil), provider.CodeInvalid)
		}
		sess, err := fs.OpenFiles(ctx, conn)
		if err != nil {
			return nil, err
		}
		defer sess.Close()
		lister, ok := sess.(provider.FileLister)
		if !ok {
			return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot list files", nil), provider.CodeInvalid)
		}
		max := in.MaxFiles
		if max <= 0 {
			max = 10000
		}
		entries, err := lister.List(ctx, in.Path, max+1)
		if err != nil {
			return nil, err
		}
		if len(entries) > max {
			return nil, provider.Business("more than %d files under %s; narrow the path", max, in.Path)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		fp := &provider.DatasetFingerprint{Method: "sha256 over the sorted list of (path, size, sha256 of the file's content); every file is read in full"}
		total := sha256.New()
		for _, e := range entries {
			full := strings.TrimSuffix(in.Path, "/") + "/" + e.Path
			r, err := sess.Open(ctx, full, 0)
			if err != nil {
				return nil, err
			}
			h := sha256.New()
			n, err := io.Copy(h, r)
			r.Close()
			if err != nil {
				return nil, provider.Transient("read "+e.Path, err)
			}
			d := provider.FileDigest{Path: e.Path, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}
			fp.Files = append(fp.Files, d)
			fp.Bytes += n
			fmt.Fprintf(total, "%s\t%d\t%s\n", d.Path, d.Size, d.SHA256)
		}
		fp.Rows = int64(len(fp.Files))
		fp.SHA256 = hex.EncodeToString(total.Sum(nil))
		return fp, nil
	}
	return nil, provider.Permanent("unknown dataset kind "+in.Kind, nil)
}

// runWorkImport exports a forge repository's issues, milestones and wiki (CAP-MIG-031).
func (w *Worker) runWorkImport(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.WorkImportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	ws, ok := p.(provider.WorkSource)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot export issues or wikis", nil), provider.CodeInvalid)
	}
	return ws.ExportWork(ctx, conn, in.Repository, in.Limits)
}

// runZoneExport reads a DNS zone for a migration (CAP-MIG-033).
func (w *Worker) runZoneExport(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.ZoneExportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	zs, ok := p.(provider.ZoneSource)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot export DNS zones", nil), provider.CodeInvalid)
	}
	return zs.ExportZone(ctx, conn, in.Zone)
}

// runCoexist assesses, starts, reads or stops coexistence by replication (CAP-MIG-018).
func (w *Worker) runCoexist(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.CoexistInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, src, err := w.connection(ctx, job, in.Source)
	if err != nil {
		return nil, err
	}
	_, dst, err := w.connectionAs(ctx, job, in.Target, "target")
	if err != nil {
		return nil, err
	}
	cx, ok := p.(provider.Coexister)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Source.Provider+" cannot keep databases in step", nil), provider.CodeInvalid)
	}
	var out jobs.CoexistResult
	switch in.Action {
	case "assess":
		out.Assessment, err = cx.CoexistAssess(ctx, src, dst, in.Request)
	case "start":
		out.Status, err = cx.CoexistStart(ctx, src, dst, in.Request)
	case "status":
		out.Status, err = cx.CoexistStatus(ctx, src, dst, in.Request)
	case "cutover", "rollback":
		out.Status, err = cx.CoexistStop(ctx, src, dst, in.Request, in.Action == "cutover")
	default:
		return nil, provider.Permanent("unknown action "+in.Action, nil)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// runDataModel creates a product's tables and reads the schema back (CAP-S2P-008).
func (w *Worker) runDataModel(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.DataModelInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	pv, ok := p.(provider.SchemaProvisioner)
	sp, ok2 := p.(provider.Migrator)
	if !ok || !ok2 {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot create schemas from a data model", nil), provider.CodeInvalid)
	}
	res, err := pv.ProvisionSchema(ctx, conn, in.Schema, in.Model, nil)
	if err != nil {
		return nil, err
	}
	obs, err := sp.Snapshot(ctx, conn, in.Schema)
	if err != nil {
		return nil, err
	}
	return jobs.DataModelResult{Provision: res, Observed: obs}, nil
}

// runPipelineExport reads a CI job definition for a pipeline migration (CAP-MIG-027).
func (w *Worker) runPipelineExport(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.PipelineExportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	ps, ok := p.(provider.PipelineSource)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot export CI pipelines", nil), provider.CodeInvalid)
	}
	return ps.ExportPipeline(ctx, conn, in.Job)
}
