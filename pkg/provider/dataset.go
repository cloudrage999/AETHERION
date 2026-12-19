package provider

import "context"

// TableFingerprinter is implemented by providers that can fingerprint a table's content for
// a dataset version (CAP-AIC-010): a row count, the columns and a SHA-256 over a canonical,
// deterministic rendering of every row, read in one consistent snapshot.
type TableFingerprinter interface {
	FingerprintTable(ctx context.Context, c Connection, database, schema, table string) (*DatasetFingerprint, error)
}

// DatasetFingerprint is the content identity of a dataset at a point in time.
type DatasetFingerprint struct {
	Rows    int64        `json:"rows"`
	Bytes   int64        `json:"bytes"`
	Columns []ColumnInfo `json:"columns,omitempty"`
	Files   []FileDigest `json:"files,omitempty"`
	SHA256  string       `json:"sha256"`
	Method  string       `json:"method"`
}

// FileDigest is one file of a file-tree dataset.
type FileDigest struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
