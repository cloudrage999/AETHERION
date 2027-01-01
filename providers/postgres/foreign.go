package postgres

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Rows from another engine (CAP-MIG-020). They are staged in a temporary table on the
// target with the source's translated types, then mapped by the same SQL transforms and
// written, reconciled and validated by the same code as a PostgreSQL-to-PostgreSQL copy.

var _ provider.RowSink = (*Provider)(nil)

var stageTypeRe = regexp.MustCompile(`^[a-z][a-z ]{1,40}(\(\d{1,4}(,\d{1,4})?\))?$`)

const stageTable = "aeth_src"

// stage loads rows into a temporary table inside tx. Rows that do not fit their translated
// types (a MySQL zero date, an out-of-range time) are isolated one at a time and returned
// as rejects, keyed by keyCol when it is one of the columns.
func stage(ctx context.Context, tx pgx.Tx, rows *provider.RowBatch, keyCol string) ([]provider.RejectedRow, error) {
	if rows == nil || len(rows.Columns) == 0 || len(rows.Columns) != len(rows.Types) {
		return nil, provider.Permanent("row batch without matching columns and types", nil)
	}
	defs := make([]string, len(rows.Columns))
	keyIdx := -1
	for i, c := range rows.Columns {
		if !stageTypeRe.MatchString(rows.Types[i]) {
			return nil, provider.Permanent(fmt.Sprintf("column %s has an unsupported type %q", c, rows.Types[i]), nil)
		}
		defs[i] = qi(c) + " " + rows.Types[i]
		if c == keyCol {
			keyIdx = i
		}
	}
	if _, err := tx.Exec(ctx, "DROP TABLE IF EXISTS pg_temp."+stageTable+"; CREATE TEMP TABLE "+stageTable+" ("+strings.Join(defs, ", ")+") ON COMMIT DROP"); err != nil {
		return nil, classify("stage table", err)
	}
	pc := tx.Conn().PgConn()
	copySQL := "COPY pg_temp." + stageTable + " FROM STDIN"
	if _, err := tx.Exec(ctx, "SAVEPOINT stage"); err != nil {
		return nil, classify("savepoint", err)
	}
	_, err := pc.CopyFrom(ctx, bytes.NewReader(rows.Copy), copySQL)
	if err == nil {
		return nil, nil
	}
	if !rejectable(err) {
		return nil, classify("stage rows", err)
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT stage"); err != nil {
		return nil, classify("savepoint", err)
	}
	var rejects []provider.RejectedRow
	for _, line := range bytes.SplitAfter(rows.Copy, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, "SAVEPOINT row"); err != nil {
			return nil, classify("savepoint", err)
		}
		if _, err := pc.CopyFrom(ctx, bytes.NewReader(line), copySQL); err != nil {
			if !rejectable(err) {
				return nil, classify("stage row", err)
			}
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT row"); err != nil {
				return nil, classify("savepoint", err)
			}
			row := strings.TrimRight(string(line), "\n")
			key := ""
			if f := strings.Split(row, "\t"); keyIdx >= 0 && keyIdx < len(f) {
				key = f[keyIdx]
			}
			if len(row) > 4096 {
				row = strings.ToValidUTF8(row[:4096], "")
			}
			rejects = append(rejects, provider.RejectedRow{Key: key, Reason: "source value does not fit the translated type: " + pgMessage(err), Row: row})
			continue
		}
		if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT row"); err != nil {
			return nil, classify("savepoint", err)
		}
	}
	return rejects, nil
}

// CopyChunkFrom maps staged rows and writes them like CopyChunk.
func (p *Provider) CopyChunkFrom(ctx context.Context, dst provider.Connection, req provider.ChunkRequest, rows *provider.RowBatch) (*provider.ChunkResult, error) {
	if !userSchema(req.TargetSchema) {
		return nil, provider.Permanent("invalid schema name", nil)
	}
	if (req.Key == "") != (req.TargetKey == "") {
		return nil, provider.Permanent("key and target key must both be set or both be empty", nil)
	}
	start := time.Now()
	sel, _, err := selectList(req.Columns)
	if err != nil {
		return nil, err
	}
	conn, _, err := p.connect(ctx, dst, "")
	if err != nil {
		return nil, err
	}
	var rejects []provider.RejectedRow
	data, err := func() ([]byte, error) {
		defer conn.Close(ctx)
		tx, err := conn.Begin(ctx)
		if err != nil {
			return nil, classify("begin staging", err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, sessionSettings); err != nil {
			return nil, classify("session settings", err)
		}
		if rejects, err = stage(ctx, tx, rows, req.Key); err != nil {
			return nil, err
		}
		q := fmt.Sprintf(`COPY (SELECT * FROM (SELECT %s FROM pg_temp.%s AS r) x ORDER BY x::text COLLATE "C") TO STDOUT`, sel, stageTable)
		if req.Key != "" {
			q = fmt.Sprintf(`COPY (SELECT %s FROM pg_temp.%s AS r ORDER BY r.%s) TO STDOUT`, sel, stageTable, qi(req.Key))
		}
		var buf bytes.Buffer
		if _, err := tx.Conn().PgConn().CopyTo(ctx, &buf, q); err != nil {
			return nil, provider.Permanent("mapping staged rows: "+pgMessage(err), err)
		}
		return buf.Bytes(), nil
	}()
	if err != nil {
		return nil, err
	}
	res, err := p.writeChunk(ctx, dst, req, data, start)
	if err != nil {
		return nil, err
	}
	res.Rejected += int64(len(rejects))
	for _, r := range rejects {
		if len(res.Rejects) < maxRejectsPerChunk {
			res.Rejects = append(res.Rejects, r)
		}
	}
	return res, nil
}

// ValidateFrom compares the whole source table, staged on the target, with the target.
func (p *Provider) ValidateFrom(ctx context.Context, dst provider.Connection, t provider.ValidateTable, rows *provider.RowBatch) (*provider.TableValidation, error) {
	if !userSchema(t.TargetSchema) {
		return nil, provider.Permanent("invalid schema name", nil)
	}
	conn, _, err := p.connect(ctx, dst, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET statement_timeout='10min'; SET TimeZone='UTC'; SET DateStyle='ISO, YMD'; SET extra_float_digits=3; SET bytea_output='hex'"); err != nil {
		return nil, classify("session", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, classify("begin", err)
	}
	defer tx.Rollback(ctx)
	rejects, err := stage(ctx, tx, rows, t.Key)
	if err != nil {
		return nil, err
	}
	v, err := validateTable(ctx, conn, conn, t, "pg_temp."+stageTable, "pg_temp", stageTable)
	if err != nil {
		return nil, err
	}
	v.Notes = append(v.Notes, "source rows were read in full and staged on the target for comparison")
	if len(rejects) > 0 {
		// Rows that could not be staged are not in the staged count; count them from the source.
		v.SourceRows = rows.Rows
		v.ExpectedRows = v.SourceRows - int64(len(t.Rejected))
		v.OK = v.TargetRows == v.ExpectedRows && len(v.SampleMismatches) == 0
		for _, a := range v.Aggregates {
			v.OK = v.OK && a.Match
		}
		v.Notes = append(v.Notes, fmt.Sprintf("%d source row(s) do not fit their translated types and are left out of the aggregates", len(rejects)))
	}
	return v, nil
}
