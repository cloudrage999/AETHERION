package s3

import (
	"context"
	"io"
	"net/url"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// List implements provider.FileLister for "bucket" or "bucket/prefix" with ListObjectsV2.
// Keys ending in "/" (folder markers) are skipped.
func (f *files) List(ctx context.Context, dir string, max int) ([]provider.FileEntry, error) {
	clean, err := provider.CleanFilePath(dir)
	if err != nil {
		return nil, err
	}
	bucket, prefix, _ := strings.Cut(clean, "/")
	if !bucketRe.MatchString(bucket) {
		return nil, provider.Business("path must start with a bucket name")
	}
	if prefix != "" {
		prefix += "/"
	}
	var out []provider.FileEntry
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "max-keys": {"1000"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		var l struct {
			Contents []struct {
				Key  string `xml:"Key"`
				Size int64  `xml:"Size"`
			} `xml:"Contents"`
			IsTruncated bool   `xml:"IsTruncated"`
			Next        string `xml:"NextContinuationToken"`
		}
		code, err := f.c.do(ctx, "GET", bucket, q, nil, &l)
		if err != nil {
			return nil, err
		}
		if code == 404 {
			return nil, nil
		}
		for _, o := range l.Contents {
			rel := strings.TrimPrefix(o.Key, prefix)
			if rel == "" || strings.HasSuffix(rel, "/") {
				continue
			}
			if _, err := provider.CleanFilePath(rel); err != nil {
				continue // keys that are not safe relative paths are not backed up
			}
			out = append(out, provider.FileEntry{Path: rel, Size: o.Size})
			if len(out) >= max {
				return out, nil
			}
		}
		if !l.IsTruncated || l.Next == "" {
			return out, nil
		}
		token = l.Next
	}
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
