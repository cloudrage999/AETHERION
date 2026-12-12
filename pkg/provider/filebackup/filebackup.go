// Package filebackup backs up and restores directory trees of any file or object store
// session that can list (CAP-BDR-007). A backup scope is a directory, or bucket/prefix for
// object stores; the archive is a gzip-compressed tar of scope/relative-path entries; every
// file is a manifest entry with its size and SHA-256, so a restore test can prove each
// restored file byte for byte. Restores only ever write into an empty target directory.
package filebackup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// MaxFiles bounds one backup.
const MaxFiles = 50000

// Support is the BackupSupport file stores declare.
func Support(encryption string, limits ...string) *provider.BackupSupport {
	return &provider.BackupSupport{Support: provider.Supported, Method: provider.BackupMethodFiles,
		Consistency: "per-file: each file is read once, in full; files changed during the backup are captured as of their read",
		Scope:       "directories (or bucket/prefix): every file below them, recursively; empty directories, permissions and ownership are not kept",
		Encryption:  encryption + "; archives are encrypted at rest by the control plane",
		Limitations: append([]string{fmt.Sprintf("At most %d files per backup.", MaxFiles), "Restores go into a new, empty directory; existing files are never overwritten."}, limits...),
		Docs:        "docs/guides/file-backups.md"}
}

func lister(fs provider.FileSession) (provider.FileLister, error) {
	l, ok := fs.(provider.FileLister)
	if !ok {
		return nil, provider.Permanent("this file store cannot list directories", nil)
	}
	return l, nil
}

// Backup archives the scopes into w.
func Backup(ctx context.Context, fs provider.FileSession, engine string, scopes []string, w io.Writer) (*provider.BackupManifest, error) {
	l, err := lister(fs)
	if err != nil {
		return nil, err
	}
	m := &provider.BackupManifest{FormatVersion: 1, Engine: engine, SnapshotAt: time.Now().UTC(), Schemas: scopes, Consistency: "per_file",
		ConsistencyNote: "files are read one by one; a file written during the backup is captured as it was when read", Objects: map[string]int{},
		Limitations: []string{"empty directories, permissions, ownership and extended attributes are not kept"}}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	total := 0
	for _, scope := range scopes {
		files, err := l.List(ctx, scope, MaxFiles-total+1)
		if err != nil {
			return nil, err
		}
		if total += len(files); total > MaxFiles {
			return nil, provider.Business("more than %d files; split the backup into smaller paths", MaxFiles)
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
		for _, f := range files {
			tm, err := addFile(ctx, fs, tw, scope, f)
			if err != nil {
				return nil, err
			}
			m.Tables = append(m.Tables, *tm)
		}
		m.Objects["files"] += len(files)
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return m, nil
}

func addFile(ctx context.Context, fs provider.FileSession, tw *tar.Writer, scope string, f provider.FileEntry) (*provider.TableManifest, error) {
	rc, err := fs.Open(ctx, path.Join(scope, f.Path), 0)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	// The size listed may be stale; read the file into the archive only as far as it was
	// listed, and fail if it shrank, so the header and the content always agree.
	if err := tw.WriteHeader(&tar.Header{Name: path.Join(scope, f.Path), Mode: 0o600, Size: f.Size, ModTime: time.Now().UTC(), Typeflag: tar.TypeReg}); err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(rc, f.Size))
	if err != nil {
		return nil, provider.Transient("reading "+f.Path, err)
	}
	if n != f.Size {
		return nil, provider.Transient(fmt.Sprintf("%s changed size during the backup (%d of %d bytes)", f.Path, n, f.Size), nil)
	}
	return &provider.TableManifest{Schema: scope, Name: f.Path, Rows: f.Size, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// Restore writes the archive's scopes into new directories (src scope -> dst) and reads every
// restored file back to report its size and hash.
func Restore(ctx context.Context, fs provider.FileSession, req provider.RestoreRequest, r io.Reader) (*provider.RestoreResult, error) {
	start := time.Now()
	l, err := lister(fs)
	if err != nil {
		return nil, err
	}
	srcs := make([]string, 0, len(req.Schemas))
	for src, dst := range req.Schemas {
		if _, err := provider.CleanFilePath(dst); err != nil {
			return nil, err
		}
		existing, err := l.List(ctx, dst, 1)
		if err != nil {
			return nil, err
		}
		if len(existing) > 0 {
			return nil, provider.Business("restore target %s is not empty; restores never overwrite files", dst)
		}
		srcs = append(srcs, src)
	}
	// Longest scope first, so nested names resolve to the most specific scope.
	slices.SortFunc(srcs, func(a, b string) int { return len(b) - len(a) })
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, provider.Permanent("archive is not gzip", err)
	}
	tr := tar.NewReader(gz)
	res := &provider.RestoreResult{}
	for {
		hd, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, provider.Permanent("archive is corrupt", err)
		}
		if hd.Typeflag != tar.TypeReg {
			continue
		}
		var src, rel string
		for _, s := range srcs {
			if r, ok := strings.CutPrefix(hd.Name, s+"/"); ok {
				src, rel = s, r
				break
			}
		}
		if src == "" {
			continue // a scope not being restored
		}
		if _, err := provider.CleanFilePath(rel); err != nil {
			return nil, provider.Permanent("archive entry "+hd.Name+" is not a safe path", err)
		}
		dst := path.Join(req.Schemas[src], rel)
		wc, err := fs.Create(ctx, dst, 0, hd.Size)
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(wc, tr); err != nil {
			wc.Close()
			return nil, provider.Transient("writing "+dst, err)
		}
		if err := wc.Close(); err != nil {
			return nil, provider.Transient("writing "+dst, err)
		}
	}
	// Read back what is now there.
	for src, dst := range req.Schemas {
		_ = src
		files, err := l.List(ctx, dst, MaxFiles+1)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			sum, n, err := hashFile(ctx, fs, path.Join(dst, f.Path))
			if err != nil {
				return nil, err
			}
			res.Tables = append(res.Tables, provider.TableManifest{Schema: dst, Name: f.Path, Rows: n, SHA256: sum})
		}
	}
	res.Duration = time.Since(start)
	return res, nil
}

func hashFile(ctx context.Context, fs provider.FileSession, p string) (string, int64, error) {
	rc, err := fs.Open(ctx, p, 0)
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return "", 0, provider.Transient("reading back "+p, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// DropScratch removes a restore-test directory; anything not named with the scratch prefix
// is refused.
func DropScratch(ctx context.Context, fs provider.FileSession, dir string) error {
	if !strings.HasPrefix(path.Base(dir), provider.ScratchPrefix) {
		return provider.Permanent("refusing to remove "+dir+": not a scratch directory", nil)
	}
	l, err := lister(fs)
	if err != nil {
		return err
	}
	files, err := l.List(ctx, dir, MaxFiles+1)
	if err != nil {
		return err
	}
	dirs := map[string]bool{}
	for _, f := range files {
		if err := fs.Remove(ctx, path.Join(dir, f.Path)); err != nil {
			return err
		}
		for d := path.Dir(f.Path); d != "." && d != "/"; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	ds := make([]string, 0, len(dirs))
	for d := range dirs {
		ds = append(ds, d)
	}
	slices.SortFunc(ds, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	for _, d := range ds {
		_ = fs.Remove(ctx, path.Join(dir, d)) // directories: best effort; object stores have none
	}
	_ = fs.Remove(ctx, dir)
	return nil
}

// Store adapts a FileStore provider to provider.Backuper.
type Store struct {
	Files  provider.FileStore
	Engine string
}

func (s Store) open(ctx context.Context, c provider.Connection) (provider.FileSession, error) {
	return s.Files.OpenFiles(ctx, c)
}

// Backup implements provider.Backuper.
func (s Store) Backup(ctx context.Context, c provider.Connection, req provider.BackupRequest, w io.Writer) (*provider.BackupManifest, error) {
	fs, err := s.open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	return Backup(ctx, fs, s.Engine, req.Schemas, w)
}

// Restore implements provider.Backuper.
func (s Store) Restore(ctx context.Context, c provider.Connection, req provider.RestoreRequest, r io.Reader) (*provider.RestoreResult, error) {
	fs, err := s.open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer fs.Close()
	return Restore(ctx, fs, req, r)
}

// DropScratch implements provider.Backuper.
func (s Store) DropScratch(ctx context.Context, c provider.Connection, dir string) error {
	fs, err := s.open(ctx, c)
	if err != nil {
		return err
	}
	defer fs.Close()
	return DropScratch(ctx, fs, dir)
}
