package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// runTransfer copies a file between two file stores inside the worker. It resumes into a
// partial file when the target can append, limits bandwidth, hashes what it writes, verifies
// the result (by reading it back, by default) and only then moves it into place.
func (w *Worker) runTransfer(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.TransferInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	sp, sconn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	tp, tconn, err := w.connectionAs(ctx, job, in.Target, "target")
	if err != nil {
		return nil, err
	}
	sfs, ok1 := sp.(provider.FileStore)
	tfs, ok2 := tp.(provider.FileStore)
	if !ok1 || !ok2 {
		return nil, provider.Permanent("both connections must be file stores", nil)
	}
	src, err := sfs.OpenFiles(ctx, sconn)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	dst, err := tfs.OpenFiles(ctx, tconn)
	if err != nil {
		return nil, err
	}
	defer dst.Close()
	return Transfer(ctx, src, dst, in, func(p jobs.TransferProgress) { w.progress.Store(job.ID, p) })
}

// Transfer is the copy engine, separate from job plumbing so it can be tested with any
// FileSession pair.
func Transfer(ctx context.Context, src, dst provider.FileSession, in jobs.TransferInput, report func(jobs.TransferProgress)) (*jobs.TransferResult, error) {
	start := time.Now()
	sc, dc := src.Caps(), dst.Caps()
	if !in.AllowUnencrypted && (!sc.Encrypted || !dc.Encrypted) {
		return nil, provider.Permanent(fmt.Sprintf("refusing an unencrypted transport (source encrypted: %v, target encrypted: %v); set allow_unencrypted to accept it", sc.Encrypted, dc.Encrypted), nil)
	}
	st, err := src.Stat(ctx, in.SourcePath)
	if err != nil {
		return nil, err
	}
	if !st.Exists {
		return nil, provider.WithCode(provider.Business("source %s does not exist", in.SourcePath), provider.CodeNotFound)
	}
	if in.MaxBytes > 0 && st.Size > in.MaxBytes {
		return nil, provider.Business("the file is %d bytes; the transfer quota allows %d", st.Size, in.MaxBytes)
	}
	final, err := provider.CleanFilePath(in.TargetPath)
	if err != nil {
		return nil, err
	}
	if ft, err := dst.Stat(ctx, final); err != nil {
		return nil, err
	} else if ft.Exists && !in.Overwrite {
		return nil, provider.WithCode(provider.Business("target %s exists; set overwrite to replace it", final), provider.CodeConflict)
	}
	// The partial file name carries the source size and modification time, so a source that
	// changed between attempts never resumes into stale bytes.
	tmp := final
	if dc.Rename {
		id := in.TransferID
		if len(id) > 8 {
			id = id[:8]
		}
		tmp = fmt.Sprintf(".%s.aetherion-part-%s-%d-%d", path.Base(final), id, st.Size, st.ModTime.Unix())
		if dir := path.Dir(final); dir != "." {
			tmp = dir + "/" + tmp
		}
	}
	h := sha256.New()
	var offset int64
	if dc.Append && tmp != final {
		if pt, err := dst.Stat(ctx, tmp); err != nil {
			return nil, err
		} else if pt.Exists && pt.Size > 0 && pt.Size <= st.Size {
			// Hash what is already there by reading it back.
			r, err := dst.Open(ctx, tmp, 0)
			if err != nil {
				return nil, err
			}
			n, err := io.Copy(h, io.LimitReader(r, pt.Size))
			r.Close()
			if err != nil || n != pt.Size {
				h.Reset()
			} else {
				offset = pt.Size
			}
		}
	}
	var done atomic.Int64
	done.Store(offset)
	stop := make(chan struct{})
	reported := make(chan struct{})
	go func() {
		defer close(reported)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				el := time.Since(start).Seconds()
				report(jobs.TransferProgress{Bytes: done.Load(), Total: st.Size, ResumedFrom: offset, BPS: int64(float64(done.Load()-offset) / el)})
			}
		}
	}()
	var once sync.Once
	stopReporter := func() { once.Do(func() { close(stop); <-reported }) }
	defer stopReporter()
	if offset < st.Size || st.Size == 0 {
		r, err := src.Open(ctx, in.SourcePath, offset)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		wc, err := dst.Create(ctx, tmp, offset, st.Size)
		if errors.Is(err, provider.ErrUnsupported) && offset > 0 {
			// cannot append after all: start over
			offset = 0
			h.Reset()
			r.Close()
			if r, err = src.Open(ctx, in.SourcePath, 0); err != nil {
				return nil, err
			}
			wc, err = dst.Create(ctx, tmp, 0, st.Size)
		}
		if err != nil {
			return nil, err
		}
		var reader io.Reader = io.LimitReader(r, st.Size-offset)
		if in.BandwidthBPS > 0 {
			reader = &limited{r: reader, bps: in.BandwidthBPS, start: time.Now(), ctx: ctx}
		}
		buf := make([]byte, 1<<20)
		n, cerr := io.CopyBuffer(io.MultiWriter(wc, h, counter{&done}), reader, buf)
		werr := wc.Close()
		if cerr != nil || werr != nil {
			// Transient: the next attempt resumes from what reached the target.
			return nil, provider.Transient(fmt.Sprintf("transfer interrupted after %d bytes", offset+n), errors.Join(cerr, werr))
		}
		if offset+n != st.Size {
			return nil, provider.Transient(fmt.Sprintf("source ended after %d of %d bytes", offset+n, st.Size), nil)
		}
	}
	// A source that was written during the copy gives a mix of two states that never existed. Its
	// checksum matches the target, so only the source itself can tell.
	now, err := src.Stat(ctx, in.SourcePath)
	if err != nil {
		return nil, err
	}
	if !now.Exists || now.Size != st.Size || !now.ModTime.Equal(st.ModTime) {
		_ = dst.Remove(ctx, tmp)
		return nil, provider.Transient("the source file changed while it was copied; the copy was discarded", nil)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	res := &jobs.TransferResult{Bytes: st.Size, SHA256: sum, ResumedFrom: offset, SourceEncrypted: sc.Encrypted, TargetEncrypted: dc.Encrypted}
	if in.ExpectedSHA256 != "" && in.ExpectedSHA256 != sum {
		_ = dst.Remove(ctx, tmp)
		return nil, provider.Business("checksum mismatch: expected %s, transferred %s", in.ExpectedSHA256, sum)
	}
	// Verify the bytes at the target.
	vt, err := dst.Stat(ctx, tmp)
	if err != nil {
		return nil, err
	}
	if !vt.Exists || vt.Size != st.Size {
		return nil, provider.Transient(fmt.Sprintf("target holds %d bytes, expected %d", vt.Size, st.Size), nil)
	}
	res.VerifiedBy = "size"
	if in.Verify != "size" {
		r, err := dst.Open(ctx, tmp, 0)
		if err != nil {
			return nil, err
		}
		vh := sha256.New()
		_, err = io.Copy(vh, r)
		r.Close()
		if err != nil {
			return nil, provider.Transient("could not read the target back", err)
		}
		if got := hex.EncodeToString(vh.Sum(nil)); got != sum {
			_ = dst.Remove(ctx, tmp)
			return nil, provider.Business("read-back checksum %s differs from the transferred %s; the partial file was removed", got, sum)
		}
		res.VerifiedBy = "readback_sha256"
	}
	if tmp != final {
		if err := dst.Rename(ctx, tmp, final); err != nil {
			return nil, err
		}
	}
	res.DurationMS = time.Since(start).Milliseconds()
	if s := time.Since(start).Seconds(); s > 0 {
		res.AvgBPS = int64(float64(st.Size-offset) / s)
	}
	stopReporter()
	report(jobs.TransferProgress{Bytes: st.Size, Total: st.Size, ResumedFrom: offset, BPS: res.AvgBPS})
	return res, nil
}

type counter struct{ n *atomic.Int64 }

func (c counter) Write(b []byte) (int, error) { c.n.Add(int64(len(b))); return len(b), nil }

// limited throttles reads to bps bytes per second on average.
type limited struct {
	r     io.Reader
	bps   int64
	start time.Time
	read  int64
	ctx   context.Context
}

func (l *limited) Read(b []byte) (int, error) {
	if max := l.bps / 4; int64(len(b)) > max && max > 0 {
		b = b[:max]
	}
	n, err := l.r.Read(b)
	l.read += int64(n)
	want := time.Duration(float64(l.read) / float64(l.bps) * float64(time.Second))
	if d := want - time.Since(l.start); d > 0 {
		select {
		case <-time.After(d):
		case <-l.ctx.Done():
			return n, l.ctx.Err()
		}
	}
	return n, err
}
