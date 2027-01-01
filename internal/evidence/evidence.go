// Package evidence stores content-addressed evidence bundles in a blob store.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// BlobStore stores immutable blobs by SHA-256. Implementations: filesystem (here), S3 (planned).
type BlobStore interface {
	Put(ctx context.Context, tenantID string, data []byte) (sha string, uri string, err error)
	Get(ctx context.Context, tenantID, sha string) ([]byte, error)
}

// FSStore is a filesystem blob store: <dir>/<tenant>/<sha[0:2]>/<sha>.
type FSStore struct{ Dir string }

var shaRe = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (f FSStore) path(tenantID, sha string) (string, error) {
	if !ids.Valid(tenantID) || !shaRe.MatchString(sha) {
		return "", errors.New("invalid blob key")
	}
	return filepath.Join(f.Dir, tenantID, sha[:2], sha), nil
}

// Put writes data if absent (content addressing makes writes idempotent).
func (f FSStore) Put(_ context.Context, tenantID string, data []byte) (string, string, error) {
	h := sha256.Sum256(data)
	sha := hex.EncodeToString(h[:])
	p, err := f.path(tenantID, sha)
	if err != nil {
		return "", "", err
	}
	if have, err := os.ReadFile(p); err == nil && bytes.Equal(have, data) {
		return sha, "file://" + p, nil
	} // absent, or damaged: a crash can leave a file that is empty or cut off
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return "", "", err
	}
	tmp := p + ".tmp-" + ids.New()
	if err := writeSynced(tmp, data, 0o440); err != nil {
		_ = os.Remove(tmp)
		return "", "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return "", "", err
	}
	// The record of this blob is about to be committed, so the blob must survive a power loss too.
	if err := syncDir(filepath.Dir(p)); err != nil {
		return "", "", err
	}
	return sha, "file://" + p, nil
}

func writeSynced(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		err = nil // some network file systems cannot; the file itself is on disk
	}
	return errors.Join(err, d.Close())
}

// Get reads a blob and re-verifies its hash.
func (f FSStore) Get(_ context.Context, tenantID, sha string) ([]byte, error) {
	p, err := f.path(tenantID, sha)
	if err != nil {
		return nil, err
	}
	fh, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, 64<<20))
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != sha {
		return nil, fmt.Errorf("blob %s failed integrity check", sha)
	}
	return b, nil
}

// Record is an evidence row.
type Record struct {
	ID         string         `json:"id"`
	Subject    string         `json:"subject"`
	Kind       string         `json:"kind"`
	BlobSHA256 string         `json:"blob_sha256"`
	SizeBytes  int64          `json:"size_bytes"`
	Summary    map[string]any `json:"summary"`
	CreatedAt  time.Time      `json:"created_at"`
}

// Service persists evidence.
type Service struct {
	Store BlobStore
	// OnSaved runs in the saving transaction after each record is stored (used to replicate
	// bundles to a customer-controlled vault, CAP-XPR-008).
	OnSaved func(ctx context.Context, tx pgx.Tx, tenantID, cellID string, r *Record) error
}

// Bundle is the JSON document stored as an evidence bundle. Items carry their own hashes so a
// reviewer can verify each part independently of AETHERION.
type Bundle struct {
	Format    string         `json:"format"`
	Subject   string         `json:"subject"`
	Kind      string         `json:"kind"`
	CreatedAt time.Time      `json:"created_at"`
	Items     []BundleItem   `json:"items"`
	Summary   map[string]any `json:"summary"`
}

// BundleItem is one hashed part of a bundle.
type BundleItem struct {
	Name   string          `json:"name"`
	SHA256 string          `json:"sha256"`
	Body   json.RawMessage `json:"body"`
}

// NewItem creates a hashed bundle item from any JSON-serialisable value.
func NewItem(name string, v any) (BundleItem, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return BundleItem{}, err
	}
	h := sha256.Sum256(b)
	return BundleItem{Name: name, SHA256: hex.EncodeToString(h[:]), Body: b}, nil
}

// VerifyBundle recomputes item hashes over the compact JSON form of each body (the bundle
// file itself is pretty-printed); returns the names of items that fail.
func VerifyBundle(b *Bundle) []string {
	var bad []string
	for _, it := range b.Items {
		var buf bytes.Buffer
		if err := json.Compact(&buf, it.Body); err != nil {
			bad = append(bad, it.Name)
			continue
		}
		h := sha256.Sum256(buf.Bytes())
		if hex.EncodeToString(h[:]) != it.SHA256 {
			bad = append(bad, it.Name)
		}
	}
	return bad
}

// Save writes the bundle blob and its index row in tx.
func (s *Service) Save(ctx context.Context, tx pgx.Tx, tenantID, cellID string, b *Bundle) (*Record, error) {
	b.Format = "aetherion.evidence.v1"
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	sha, uri, err := s.Store.Put(ctx, tenantID, data)
	if err != nil {
		return nil, err
	}
	r := &Record{ID: ids.New(), Subject: b.Subject, Kind: b.Kind, BlobSHA256: sha, SizeBytes: int64(len(data)), Summary: b.Summary}
	err = tx.QueryRow(ctx, `INSERT INTO evidence(id,tenant_id,cell_id,subject,kind,blob_sha256,blob_uri,size_bytes,summary)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at`, r.ID, tenantID, cellID, r.Subject, r.Kind, sha, uri, r.SizeBytes, b.Summary).Scan(&r.CreatedAt)
	if err == nil && s.OnSaved != nil {
		err = s.OnSaved(ctx, tx, tenantID, cellID, r)
	}
	return r, err
}

// Get loads an evidence record.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Record, error) {
	r := &Record{}
	err := tx.QueryRow(ctx, `SELECT id,subject,kind,blob_sha256,size_bytes,summary,created_at FROM evidence WHERE id=$1`, id).
		Scan(&r.ID, &r.Subject, &r.Kind, &r.BlobSHA256, &r.SizeBytes, &r.Summary, &r.CreatedAt)
	return r, db.NotFound(err)
}

// List returns evidence newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string, limit int) ([]Record, error) {
	rows, err := tx.Query(ctx, `SELECT id,subject,kind,blob_sha256,size_bytes,summary,created_at FROM evidence WHERE $2='' OR (created_at,id) < (SELECT created_at,id FROM evidence WHERE id=nullif($2,'')::uuid)
		ORDER BY created_at DESC, id DESC LIMIT $1`, limit, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Record, error) {
		var x Record
		err := r.Scan(&x.ID, &x.Subject, &x.Kind, &x.BlobSHA256, &x.SizeBytes, &x.Summary, &x.CreatedAt)
		return x, err
	})
}

// Delete removes a blob. Content addressing means callers must first make sure no other
// evidence row in the tenant references the same hash.
func (f FSStore) Delete(_ context.Context, tenantID, sha string) error {
	p, err := f.path(tenantID, sha)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Deleter is implemented by blob stores that support retention deletes.
type Deleter interface {
	Delete(ctx context.Context, tenantID, sha string) error
}
