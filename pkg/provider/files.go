package provider

import (
	"context"
	"errors"
	"io"
	"path"
	"strings"
	"time"
)

// FileStore is implemented by providers whose systems hold files or objects (SFTP, SMB,
// WebDAV, S3, ...). The worker uses it for server-to-server transfers: data streams from one
// session to another inside the worker and never passes through the control plane or a
// browser (CAP-TRF-001).
type FileStore interface {
	// OpenFiles opens a session; the caller closes it.
	OpenFiles(ctx context.Context, conn Connection) (FileSession, error)
}

// FileInfo describes one file or object.
type FileInfo struct {
	Exists  bool
	Size    int64
	ModTime time.Time
}

// FileSession is an open connection to a file store. Paths are slash-separated and relative
// to the connection's configured root (for S3: "bucket/key").
type FileSession interface {
	Stat(ctx context.Context, p string) (FileInfo, error)
	// Open reads from offset (offset > 0 resumes).
	Open(ctx context.Context, p string, offset int64) (io.ReadCloser, error)
	// Create writes a file; offset > 0 appends to an existing partial file and is only valid
	// when Caps().Append is true. size is the final size when known (-1 otherwise).
	Create(ctx context.Context, p string, offset, size int64) (io.WriteCloser, error)
	Rename(ctx context.Context, from, to string) error
	Remove(ctx context.Context, p string) error
	Caps() FileCaps
	Close() error
}

// FileCaps states what a session supports.
type FileCaps struct {
	Append    bool // Create with offset > 0 (resumable writes)
	Rename    bool // atomic rename (write to a temporary name, then rename)
	Encrypted bool // the transport is encrypted (SSH, TLS, SMB3 encryption)
}

// ErrUnsupported is returned for operations a store cannot do.
var ErrUnsupported = errors.New("not supported by this file store")

// CleanFilePath validates a relative path: no absolute paths, no "..", no empty segments,
// no control characters. It returns the cleaned path.
func CleanFilePath(p string) (string, error) {
	if p == "" || len(p) > 1024 || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00\r\n") {
		return "", Business("path must be relative, slash-separated and at most 1024 characters")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", Business("path must not contain empty, . or .. segments")
		}
	}
	return path.Clean(p), nil
}

// FileEntry is one file found by List.
type FileEntry struct {
	Path string // relative to the listed directory
	Size int64
}

// FileLister is implemented by sessions that can list a directory tree (CAP-BDR-007). List
// returns the files (not directories) under dir, recursively, at most max of them; a
// missing directory lists as empty.
type FileLister interface {
	List(ctx context.Context, dir string, max int) ([]FileEntry, error)
}
