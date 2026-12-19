package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

var _ provider.TableFingerprinter = (*Provider)(nil)

// hashCounter hashes COPY text and counts its lines (rows).
type hashCounter struct {
	h     io.Writer
	rows  int64
	bytes int64
}

func (w *hashCounter) Write(b []byte) (int, error) {
	for _, c := range b {
		if c == '\n' {
			w.rows++
		}
	}
	w.bytes += int64(len(b))
	return w.h.Write(b)
}

// FingerprintTable hashes every row of a table, ordered by its text form, in one
// repeatable-read snapshot (CAP-AIC-010).
func (p *Provider) FingerprintTable(ctx context.Context, c provider.Connection, database, schema, table string) (*provider.DatasetFingerprint, error) {
	if !validDBName(database) || !userSchema(schema) || !identRe.MatchString(table) {
		return nil, provider.Permanent("invalid database, schema or table name", nil)
	}
	conn, _, err := p.connect(ctx, c, database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, classify("begin", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, sessionSettings); err != nil {
		return nil, classify("session settings", err)
	}
	fp := &provider.DatasetFingerprint{Method: "sha256 of the table's rows as PostgreSQL COPY text (UTC, ISO dates, hex bytea), ordered by row text in the C collation, read in one repeatable-read snapshot"}
	rows, err := tx.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull FROM pg_attribute a
		WHERE a.attrelid = $1::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, qi(schema, table))
	if err != nil {
		return nil, provider.WithCode(provider.Business("table %s.%s not found", schema, table), provider.CodeNotFound)
	}
	for rows.Next() {
		var ci provider.ColumnInfo
		if err := rows.Scan(&ci.Name, &ci.Type, &ci.Nullable); err != nil {
			rows.Close()
			return nil, classify("columns", err)
		}
		fp.Columns = append(fp.Columns, ci)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify("columns", err)
	}
	h := sha256.New()
	// The column list is part of the identity: the same rows under another shape differ.
	for _, ci := range fp.Columns {
		fmt.Fprintf(h, "%s %s\n", ci.Name, ci.Type)
	}
	hc := &hashCounter{h: h}
	q := fmt.Sprintf(`COPY (SELECT * FROM %s AS t ORDER BY t::text COLLATE "C") TO STDOUT`, qi(schema, table))
	if _, err := tx.Conn().PgConn().CopyTo(ctx, hc, q); err != nil {
		return nil, classify("read table", err)
	}
	fp.Rows, fp.Bytes, fp.SHA256 = hc.rows, hc.bytes, hex.EncodeToString(h.Sum(nil))
	return fp, nil
}
