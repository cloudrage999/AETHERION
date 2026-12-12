package sftp

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// List implements provider.FileLister: regular files below dir, recursively; symbolic links
// are not followed, so a backup cannot escape the root.
func (s *session) List(_ context.Context, dir string, max int) ([]provider.FileEntry, error) {
	a, err := s.abs(dir)
	if err != nil {
		return nil, err
	}
	if _, err := s.sftp.Lstat(a); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []provider.FileEntry
	w := s.sftp.Walk(a)
	for w.Step() {
		if err := w.Err(); err != nil {
			return nil, classify(err)
		}
		fi := w.Stat()
		if !fi.Mode().IsRegular() {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(w.Path(), a), "/")
		out = append(out, provider.FileEntry{Path: path.Clean(rel), Size: fi.Size()})
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

func (p *Provider) store() filebackup.Store { return filebackup.Store{Files: p, Engine: Name} }

// Backup implements provider.Backuper (CAP-BDR-007).
func (p *Provider) Backup(ctx context.Context, c provider.Connection, req provider.BackupRequest, w io.Writer) (*provider.BackupManifest, error) {
	return p.store().Backup(ctx, c, req, w)
}

// Restore implements provider.Backuper.
func (p *Provider) Restore(ctx context.Context, c provider.Connection, req provider.RestoreRequest, r io.Reader) (*provider.RestoreResult, error) {
	return p.store().Restore(ctx, c, req, r)
}

// DropScratch implements provider.Backuper.
func (p *Provider) DropScratch(ctx context.Context, c provider.Connection, dir string) error {
	return p.store().DropScratch(ctx, c, dir)
}
