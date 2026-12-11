package provider

import (
	"context"
	"io"
	"time"
)

// Object lock modes (CAP-BDR-003). Governance can be lifted by a privileged principal of the
// store; compliance cannot be shortened or removed by anyone until it expires.
const (
	LockNone       = "none"
	LockGovernance = "governance"
	LockCompliance = "compliance"
)

// ObjectLock asks the store to keep a version immutable until RetainUntil.
type ObjectLock struct {
	Mode        string    `json:"mode"`
	RetainUntil time.Time `json:"retain_until,omitempty"`
}

// ImmutableObject is what the store reports about one stored version.
type ImmutableObject struct {
	VersionID   string    `json:"version_id"`
	Size        int64     `json:"size"`
	Mode        string    `json:"mode"` // as the store reports it, lower case; none when unlocked
	RetainUntil time.Time `json:"retain_until,omitempty"`
	LegalHold   bool      `json:"legal_hold"`
}

// ImmutableStore writes versioned objects that the store itself refuses to delete or
// overwrite until their lock expires (CAP-BDR-003/004). Implementations must check the
// target supports locking before writing when a lock is asked for, never silently write
// an unlocked object instead.
type ImmutableStore interface {
	// PutImmutable writes body (exactly size bytes whose SHA-256 and MD5 are given, hex)
	// to path ("bucket/key") under lock.
	PutImmutable(ctx context.Context, conn Connection, path string, body io.Reader, size int64, sha256Hex, md5Hex string, lock ObjectLock) (ImmutableObject, error)
	// StatVersion reports one version, including its lock as the store sees it now.
	StatVersion(ctx context.Context, conn Connection, path, versionID string) (ImmutableObject, error)
	// OpenVersion reads one version.
	OpenVersion(ctx context.Context, conn Connection, path, versionID string) (io.ReadCloser, error)
}
