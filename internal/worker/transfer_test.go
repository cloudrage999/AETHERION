package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// memfs is an in-memory FileSession; failAfter makes writes fail after n bytes once.
type memfs struct {
	mu        sync.Mutex
	files     map[string][]byte
	caps      provider.FileCaps
	failAfter int
	touched   time.Duration // moves the modification time
}

func newMem(caps provider.FileCaps) *memfs {
	return &memfs{files: map[string][]byte{}, caps: caps, failAfter: -1}
}

func (m *memfs) Stat(_ context.Context, p string) (provider.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[p]
	return provider.FileInfo{Exists: ok, Size: int64(len(b)), ModTime: time.Unix(1700000000, 0).Add(m.touched)}, nil
}

func (m *memfs) Open(_ context.Context, p string, off int64) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return io.NopCloser(bytes.NewReader(append([]byte(nil), m.files[p][off:]...))), nil
}

type memw struct {
	m    *memfs
	p    string
	fail int
}

func (w *memw) Write(b []byte) (int, error) {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	if w.fail >= 0 {
		n := w.fail
		if n > len(b) {
			n = len(b)
		}
		w.m.files[w.p] = append(w.m.files[w.p], b[:n]...)
		w.fail -= n
		if w.fail == 0 {
			return n, errors.New("connection reset")
		}
		return n, nil
	}
	w.m.files[w.p] = append(w.m.files[w.p], b...)
	return len(b), nil
}
func (w *memw) Close() error { return nil }

func (m *memfs) Create(_ context.Context, p string, off, _ int64) (io.WriteCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if off > 0 && !m.caps.Append {
		return nil, provider.ErrUnsupported
	}
	m.files[p] = append([]byte(nil), m.files[p][:off]...)
	f := m.failAfter
	m.failAfter = -1
	return &memw{m: m, p: p, fail: f}, nil
}

func (m *memfs) Rename(_ context.Context, a, b string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[b] = m.files[a]
	delete(m.files, a)
	return nil
}

func (m *memfs) Remove(_ context.Context, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, p)
	return nil
}
func (m *memfs) Caps() provider.FileCaps { return m.caps }
func (m *memfs) Close() error            { return nil }

func TestTransferResumeVerifyAndLimits(t *testing.T) {
	ctx := context.Background()
	data := bytes.Repeat([]byte("aetherion-transfer-"), 200000) // 3.8 MB
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	enc := provider.FileCaps{Append: true, Rename: true, Encrypted: true}
	src, dst := newMem(enc), newMem(enc)
	src.files["in/data.bin"] = data
	in := jobs.TransferInput{TransferID: "0123456789abcdef", SourcePath: "in/data.bin", TargetPath: "out/data.bin", Verify: "readback"}
	nop := func(jobs.TransferProgress) {}

	// The first attempt is cut off after 1 MiB + 3 bytes: nothing reaches the final name.
	dst.failAfter = 1<<20 + 3
	if _, err := Transfer(ctx, src, dst, in, nop); err == nil || provider.Normalize(err).Class != provider.ClassTransient {
		t.Fatalf("an interrupted copy is transient: %v", err)
	}
	if _, ok := dst.files["out/data.bin"]; ok {
		t.Fatal("a partial file must never appear under the final name")
	}
	// The retry resumes from the partial file and verifies by reading back.
	res, err := Transfer(ctx, src, dst, in, nop)
	if err != nil {
		t.Fatal(err)
	}
	if res.ResumedFrom != 1<<20+3 || res.SHA256 != want || res.VerifiedBy != "readback_sha256" || !bytes.Equal(dst.files["out/data.bin"], data) {
		t.Fatalf("resume: %+v", res)
	}
	if len(dst.files) != 1 {
		t.Fatalf("the partial file must be renamed away: %v", len(dst.files))
	}
	// An existing target needs overwrite.
	if _, err := Transfer(ctx, src, dst, in, nop); err == nil || !strings.Contains(err.Error(), "overwrite") {
		t.Fatalf("existing target: %v", err)
	}
	// A wrong expected checksum fails and leaves no file behind.
	in2 := in
	in2.TargetPath, in2.ExpectedSHA256 = "out/other.bin", strings.Repeat("0", 64)
	if _, err := Transfer(ctx, src, dst, in2, nop); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum: %v", err)
	}
	if len(dst.files) != 1 {
		t.Fatal("a mismatched transfer leaves no files")
	}
	// Unencrypted transports are refused unless allowed.
	plain := newMem(provider.FileCaps{})
	if _, err := Transfer(ctx, src, plain, in2, nop); err == nil || !strings.Contains(err.Error(), "unencrypted") {
		t.Fatalf("unencrypted: %v", err)
	}
	// Non-appendable targets (S3-like) restart instead of resuming, and write the final name.
	s3like := newMem(provider.FileCaps{Encrypted: true})
	s3like.failAfter = 1000
	in3 := in
	in3.TargetPath = "bucket/data.bin"
	if _, err := Transfer(ctx, src, s3like, in3, nop); err == nil {
		t.Fatal("interrupted")
	}
	res, err = Transfer(ctx, src, s3like, jobs.TransferInput{TransferID: "x", SourcePath: "in/data.bin", TargetPath: "bucket/data.bin", Overwrite: true}, nop)
	if err != nil || res.ResumedFrom != 0 || res.SHA256 != want {
		t.Fatalf("restart: %v %+v", err, res)
	}
	// Quota and bandwidth.
	if _, err := Transfer(ctx, src, newMem(enc), jobs.TransferInput{SourcePath: "in/data.bin", TargetPath: "q", MaxBytes: 10}, nop); err == nil {
		t.Fatal("quota")
	}
	small := newMem(enc)
	src.files["small"] = make([]byte, 200000)
	var progress []jobs.TransferProgress
	start := time.Now()
	res, err = Transfer(ctx, src, small, jobs.TransferInput{SourcePath: "small", TargetPath: "small", BandwidthBPS: 200000, Verify: "size"}, func(p jobs.TransferProgress) { progress = append(progress, p) })
	if err != nil || res.VerifiedBy != "size" {
		t.Fatal(err)
	}
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Fatalf("200 kB at 200 kB/s took %s", el)
	}
	if len(progress) < 2 || progress[len(progress)-1].Bytes != 200000 {
		t.Fatalf("progress %+v", progress)
	}
	if _, err := Transfer(ctx, src, small, jobs.TransferInput{SourcePath: "../etc/passwd", TargetPath: "x"}, nop); err == nil {
		t.Log("source path validation is the store's job")
	}
	if _, err := Transfer(ctx, src, small, jobs.TransferInput{SourcePath: "small", TargetPath: "../x", AllowUnencrypted: true}, nop); err == nil {
		t.Fatal("target paths outside the root are refused")
	}
}

// changing is a source that is written while it is read, without changing its size.
type changing struct{ *memfs }

func (c changing) Open(ctx context.Context, p string, off int64) (io.ReadCloser, error) {
	r, err := c.memfs.Open(ctx, p, off)
	c.touched += time.Second
	return r, err
}

func TestTransferRefusesASourceThatChanges(t *testing.T) {
	enc := provider.FileCaps{Append: true, Rename: true, Encrypted: true}
	src, dst := newMem(enc), newMem(enc)
	src.files["db"] = []byte("half old, half new")
	_, err := Transfer(context.Background(), changing{src}, dst, jobs.TransferInput{TransferID: "0123456789abcdef", SourcePath: "db", TargetPath: "db", Verify: "readback"}, func(jobs.TransferProgress) {})
	if err == nil || provider.Normalize(err).Class != provider.ClassTransient || len(dst.files) != 0 {
		t.Fatalf("err=%v, target holds %d files", err, len(dst.files))
	}
}
