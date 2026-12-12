package webdav

import (
	"context"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// List implements provider.FileLister with Depth: 1 PROPFINDs (many servers refuse
// Depth: infinity), descending into collections.
func (s *session) List(ctx context.Context, dir string, max int) ([]provider.FileEntry, error) {
	clean, err := provider.CleanFilePath(dir)
	if err != nil {
		return nil, err
	}
	var out []provider.FileEntry
	var walk func(rel string) error
	walk = func(rel string) error {
		p := path.Join(clean, rel) + "/"
		ms, code, err := s.propfind(ctx, p, "1")
		if code == 405 {
			return provider.Business("the server refused to list %s (405); Apache answers this when the folder holds its DirectoryIndex file: set \"DirectoryIndex disabled\" for the DAV location", p)
		}
		if err != nil {
			return err
		}
		if code == 404 {
			return nil
		}
		self, _ := url.Parse(s.url(p))
		for _, r := range ms.Responses {
			if len(out) >= max {
				return nil
			}
			hu, err := url.Parse(r.Href)
			if err != nil {
				continue
			}
			hp, _ := url.PathUnescape(hu.EscapedPath())
			sp, _ := url.PathUnescape(self.EscapedPath())
			name := strings.Trim(strings.TrimPrefix(strings.TrimRight(hp, "/"), strings.TrimRight(sp, "/")), "/")
			if name == "" || strings.Contains(name, "/") || name == "." || name == ".." || len(r.Props) == 0 {
				continue // the collection itself, or an entry outside it
			}
			pr := r.Props[0].Prop
			if pr.Collection != nil {
				if err := walk(path.Join(rel, name)); err != nil {
					return err
				}
				continue
			}
			n, _ := strconv.ParseInt(pr.Length, 10, 64)
			out = append(out, provider.FileEntry{Path: path.Join(rel, name), Size: n})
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
