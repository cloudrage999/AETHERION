package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path"
	"strings"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// runTree runs one step of a tree migration (CAP-MIG-022): list both trees, copy a batch of
// files, or hash a batch on both sides. Per-file failures are reported in the result; only
// failures to reach a store fail the job.
func (w *Worker) runTree(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.TreeInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	src, dst, err := w.fileSessions(ctx, job, in.Connection, in.Target)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	defer dst.Close()
	return Tree(ctx, job.Kind, src, dst, in)
}

func (w *Worker) fileSessions(ctx context.Context, job *jobs.Job, s, t jobs.ConnectionRef) (provider.FileSession, provider.FileSession, error) {
	sp, sconn, err := w.connection(ctx, job, s)
	if err != nil {
		return nil, nil, err
	}
	tp, tconn, err := w.connectionAs(ctx, job, t, "target")
	if err != nil {
		return nil, nil, err
	}
	sfs, ok1 := sp.(provider.FileStore)
	tfs, ok2 := tp.(provider.FileStore)
	if !ok1 || !ok2 {
		return nil, nil, provider.Permanent("both connections must be file stores", nil)
	}
	src, err := sfs.OpenFiles(ctx, sconn)
	if err != nil {
		return nil, nil, err
	}
	dst, err := tfs.OpenFiles(ctx, tconn)
	if err != nil {
		src.Close()
		return nil, nil, err
	}
	return src, dst, nil
}

func join(dir, p string) string {
	if dir == "" || dir == "." {
		return p
	}
	return path.Join(dir, p)
}

// Tree is the engine behind the tree jobs, separate from job plumbing for tests.
func Tree(ctx context.Context, kind string, src, dst provider.FileSession, in jobs.TreeInput) (any, error) {
	switch kind {
	case jobs.KindTreeInventory:
		sl, ok1 := src.(provider.FileLister)
		tl, ok2 := dst.(provider.FileLister)
		if !ok1 || !ok2 {
			return nil, provider.Permanent("both stores must support listing", nil)
		}
		max := in.MaxFiles
		if max <= 0 {
			max = 100000
		}
		out := jobs.TreeInventory{}
		for i, l := range []provider.FileLister{sl, tl} {
			dir := in.SourceDir
			if i == 1 {
				dir = in.TargetDir
			}
			es, err := l.List(ctx, dir, max+1)
			if err != nil {
				return nil, err
			}
			if len(es) > max {
				es, out.Truncated = es[:max], true
			}
			fs := make([]jobs.TreeFile, 0, len(es))
			for _, e := range es {
				if isPartial(e.Path) {
					continue
				}
				fs = append(fs, jobs.TreeFile{Path: e.Path, Size: e.Size})
			}
			if i == 0 {
				out.Source = fs
			} else {
				out.Target = fs
			}
		}
		return out, nil
	case jobs.KindTreeCopy:
		res := jobs.TreeBatchResult{}
		for _, f := range in.Files {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			r := jobs.TreeFileResult{Path: f.Path}
			tr, err := Transfer(ctx, src, dst, jobs.TransferInput{TransferID: in.MigrationID, SourcePath: join(in.SourceDir, f.Path), TargetPath: join(in.TargetDir, f.Path),
				Overwrite: true, Verify: in.Verify, AllowUnencrypted: in.AllowUnencrypted, BandwidthBPS: in.BandwidthBPS}, func(jobs.TransferProgress) {})
			if err != nil {
				if provider.ClassOf(err) == provider.ClassTransient {
					return nil, err // the store went away: retry the whole batch
				}
				r.Error = err.Error()
			} else {
				r.Bytes, r.SHA256 = tr.Bytes, tr.SHA256
			}
			res.Files = append(res.Files, r)
		}
		return res, nil
	case jobs.KindTreeVerify:
		res := jobs.TreeBatchResult{}
		for _, f := range in.Files {
			r := jobs.TreeFileResult{Path: f.Path}
			var err error
			if r.SHA256, r.Bytes, err = hashFile(ctx, src, join(in.SourceDir, f.Path)); err != nil {
				r.Error = "source: " + err.Error()
			} else if r.TargetSHA, r.TargetSize, err = hashFile(ctx, dst, join(in.TargetDir, f.Path)); err != nil {
				r.Error = "target: " + err.Error()
			}
			res.Files = append(res.Files, r)
		}
		return res, nil
	}
	return nil, provider.Permanent("unknown tree job "+kind, nil)
}

func hashFile(ctx context.Context, s provider.FileSession, p string) (string, int64, error) {
	st, err := s.Stat(ctx, p)
	if err != nil {
		return "", 0, err
	}
	if !st.Exists {
		return "", 0, provider.Business("%s does not exist", p)
	}
	r, err := s.Open(ctx, p, 0)
	if err != nil {
		return "", 0, err
	}
	defer r.Close()
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// isPartial matches the partial files transfers write before moving them into place.
func isPartial(p string) bool {
	b := path.Base(p)
	return strings.HasPrefix(b, ".") && strings.Contains(b, ".aetherion-part-")
}
