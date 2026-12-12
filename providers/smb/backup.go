package smb

import (
	"context"
	"errors"
	"io"
	"os"
	"path"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// List implements provider.FileLister: regular files below dir, recursively; reparse points
// (links, junctions) are not followed.
func (s *session) List(_ context.Context, dir string, max int) ([]provider.FileEntry, error) {
	a, err := s.abs(dir)
	if err != nil {
		return nil, err
	}
	if _, err := s.share.Stat(a); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, classify(err)
	}
	var out []provider.FileEntry
	var walk func(rel string) error
	walk = func(rel string) error {
		p := a
		if rel != "" {
			p = a + `\` + winPath(rel)
		}
		entries, err := s.share.ReadDir(p)
		if err != nil {
			return classify(err)
		}
		for _, e := range entries {
			if len(out) >= max {
				return nil
			}
			r := path.Join(rel, e.Name())
			switch {
			case e.Mode()&os.ModeSymlink != 0:
			case e.IsDir():
				if err := walk(r); err != nil {
					return err
				}
			case e.Mode().IsRegular():
				out = append(out, provider.FileEntry{Path: r, Size: e.Size()})
			}
		}
		return nil
	}
	return out, walk("")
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
