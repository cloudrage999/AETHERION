package filebackup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"sort"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// mem is an in-memory file session for the archive logic; live stores are covered by
// TestFileBackups against SFTP, S3, WebDAV and SMB servers.
type mem map[string][]byte

func (m mem) Stat(_ context.Context, p string) (provider.FileInfo, error) {
	b, ok := m[p]
	return provider.FileInfo{Exists: ok, Size: int64(len(b))}, nil
}
func (m mem) Open(_ context.Context, p string, _ int64) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m[p])), nil
}

type wc struct {
	bytes.Buffer
	m mem
	p string
}

func (w *wc) Close() error { w.m[w.p] = w.Bytes(); return nil }
func (m mem) Create(_ context.Context, p string, _, _ int64) (io.WriteCloser, error) {
	return &wc{m: m, p: p}, nil
}
func (m mem) Rename(context.Context, string, string) error { return nil }
func (m mem) Remove(_ context.Context, p string) error     { delete(m, p); return nil }
func (m mem) Caps() provider.FileCaps                      { return provider.FileCaps{} }
func (m mem) Close() error                                 { return nil }
func (m mem) List(_ context.Context, dir string, max int) ([]provider.FileEntry, error) {
	var out []provider.FileEntry
	for p, b := range m {
		if rel, ok := strings.CutPrefix(p, dir+"/"); ok {
			out = append(out, provider.FileEntry{Path: rel, Size: int64(len(b))})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

func TestRoundTripAndSafety(t *testing.T) {
	ctx := context.Background()
	fs := mem{"site/a.txt": []byte("a"), "site/sub/b.bin": []byte{0, 1, 2}, "site/empty": {}, "other/x": []byte("x")}
	var buf bytes.Buffer
	m, err := Backup(ctx, fs, "mem", []string{"site"}, &buf)
	if err != nil || len(m.Tables) != 3 {
		t.Fatalf("backup: %v %+v", err, m)
	}
	res, err := Restore(ctx, fs, provider.RestoreRequest{Schemas: map[string]string{"site": "aeth_rt_x"}}, bytes.NewReader(buf.Bytes()))
	if err != nil || len(res.Tables) != 3 {
		t.Fatalf("restore: %v %+v", err, res)
	}
	for _, tm := range res.Tables {
		found := false
		for _, w := range m.Tables {
			found = found || (w.Name == tm.Name && w.SHA256 == tm.SHA256 && w.Rows == tm.Rows)
		}
		if !found {
			t.Fatalf("restored %s differs", tm.Name)
		}
	}
	// Never into a non-empty target.
	if _, err := Restore(ctx, fs, provider.RestoreRequest{Schemas: map[string]string{"site": "other"}}, bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("restore over existing files")
	}
	// Scratch removal only for scratch names.
	if err := DropScratch(ctx, fs, "site"); err == nil {
		t.Fatal("dropped a non-scratch directory")
	}
	if err := DropScratch(ctx, fs, "aeth_rt_x"); err != nil || len(fs) != 4 {
		t.Fatalf("drop scratch: %v, %d files left", err, len(fs))
	}
	// An archive entry that climbs out of its scope is refused.
	var evil bytes.Buffer
	gz := gzip.NewWriter(&evil)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "site/../../etc/passwd", Size: 1, Mode: 0o600, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	tw.Close()
	gz.Close()
	if _, err := Restore(ctx, fs, provider.RestoreRequest{Schemas: map[string]string{"site": "aeth_rt_y"}}, &evil); err == nil {
		t.Fatal("path traversal accepted")
	}
}
