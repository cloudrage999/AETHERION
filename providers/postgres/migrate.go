package postgres

// PostgreSQL to PostgreSQL table-data migration (CAP-MIG-001/004/005/006/007/009/010/012/019,
// CAP-DAT-007).
//
// A chunk is one deterministic key range [lo, hi). The source range is read in a
// REPEATABLE READ snapshot with the mapping's transforms applied in SQL and exported as
// COPY text; the target range is deleted and rewritten in one transaction, so re-running a
// chunk after a crash is idempotent. Rows the target refuses are isolated one by one and
// returned as rejects instead of failing the chunk. The target range is re-read in the same
// canonical form and its checksum must equal the checksum of the rows that were accepted.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/provider"
)

var _ provider.Migrator = (*Provider)(nil)

const maxRejectsPerChunk = 1000

// Snapshot describes the tables of a schema with exact row counts.
func (p *Provider) Snapshot(ctx context.Context, c provider.Connection, schema string) (*provider.SchemaSnapshot, error) {
	if !userSchema(schema) {
		return nil, provider.Permanent("invalid schema name", nil)
	}
	conn, _, err := p.connect(ctx, c, "")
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
	s := &provider.SchemaSnapshot{Engine: "postgresql", Schema: schema, Tables: []provider.TableShape{}, Extensions: []string{}, Unsupported: []string{}}
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'), EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&s.ServerVersion, &s.Exists); err != nil {
		return nil, classify("schema", err)
	}
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version_num')::int, pg_encoding_to_char(encoding), datcollate, datctype
		FROM pg_database WHERE datname=current_database()`).Scan(&s.VersionNum, &s.Encoding, &s.Collation, &s.CType); err != nil {
		return nil, classify("database", err)
	}
	// Encryption in transit of this very session, as the server sees it (CAP-MIG-011).
	var tr provider.Transport
	var proto, cipher *string
	if err := tx.QueryRow(ctx, `SELECT ssl, version, cipher FROM pg_stat_ssl WHERE pid=pg_backend_pid()`).Scan(&tr.Encrypted, &proto, &cipher); err == nil {
		if proto != nil {
			tr.Protocol = *proto
		}
		if cipher != nil {
			tr.Cipher = *cipher
		}
		s.Transport = &tr
	}
	s.LocaleProvider = "libc"
	if s.VersionNum >= 150000 {
		if err := tx.QueryRow(ctx, `SELECT CASE datlocprovider WHEN 'i' THEN 'icu' WHEN 'b' THEN 'builtin' ELSE 'libc' END FROM pg_database WHERE datname=current_database()`).
			Scan(&s.LocaleProvider); err != nil {
			return nil, classify("locale provider", err)
		}
	}
	rows, err := tx.Query(ctx, `SELECT name FROM pg_available_extensions ORDER BY 1`)
	if err != nil {
		return nil, classify("available extensions", err)
	}
	if s.AvailableExtensions, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, classify("available extensions", err)
	}
	rows, err = tx.Query(ctx, `SELECT extname FROM pg_extension WHERE extname<>'plpgsql' ORDER BY 1`)
	if err != nil {
		return nil, classify("extensions", err)
	}
	if s.Extensions, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, classify("extensions", err)
	}
	if !s.Exists {
		return s, nil
	}
	rows, err = tx.Query(ctx, `SELECT c.relname, c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname=$1 AND c.relkind IN ('r','p','m','f') ORDER BY c.relname`, schema)
	if err != nil {
		return nil, classify("tables", err)
	}
	type rel struct{ name, kind string }
	rels, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (rel, error) { var x rel; return x, r.Scan(&x.name, &x.kind) })
	if err != nil {
		return nil, classify("tables", err)
	}
	for _, r := range rels {
		switch r.kind {
		case "p":
			s.Unsupported = append(s.Unsupported, "partitioned table "+r.name)
			continue
		case "m":
			s.Unsupported = append(s.Unsupported, "materialized view "+r.name)
			continue
		case "f":
			s.Unsupported = append(s.Unsupported, "foreign table "+r.name)
			continue
		}
		t, err := tableShape(ctx, tx, schema, r.name)
		if err != nil {
			return nil, err
		}
		s.Tables = append(s.Tables, *t)
	}
	return s, nil
}

func tableShape(ctx context.Context, tx pgx.Tx, schema, name string) (*provider.TableShape, error) {
	rel := qi(schema, name)
	t := &provider.TableShape{Name: name, Columns: []provider.ColumnShape{}, PrimaryKey: []string{}, ForeignKeys: []provider.ForeignKeyShape{}, Indexes: []string{}, Checks: []string{}}
	rows, err := tx.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, COALESCE(pg_get_expr(d.adbin, d.adrelid),''),
		a.attgenerated<>'', CASE a.attidentity WHEN 'a' THEN 'always' WHEN 'd' THEN 'by_default' ELSE '' END
		FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
		WHERE a.attrelid=$1::regclass AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum`, rel)
	if err != nil {
		return nil, classify("columns", err)
	}
	if t.Columns, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (provider.ColumnShape, error) {
		var c provider.ColumnShape
		err := r.Scan(&c.Name, &c.Type, &c.Nullable, &c.Default, &c.Generated, &c.Identity)
		if c.Generated {
			c.Default = ""
		}
		return c, err
	}); err != nil {
		return nil, classify("columns", err)
	}
	rows, err = tx.Query(ctx, `SELECT a.attname FROM pg_index i JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum, ord) ON true
		JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum WHERE i.indrelid=$1::regclass AND i.indisprimary ORDER BY k.ord`, rel)
	if err != nil {
		return nil, classify("primary key", err)
	}
	if t.PrimaryKey, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, classify("primary key", err)
	}
	if err := tx.QueryRow(ctx, `SELECT GREATEST(c.reltuples,0)::bigint, pg_total_relation_size(c.oid) FROM pg_class c WHERE c.oid=$1::regclass`, rel).
		Scan(&t.RowEstimate, &t.SizeBytes); err != nil {
		return nil, classify("size", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+rel).Scan(&t.Rows); err != nil {
		return nil, classify("count", err)
	}
	rows, err = tx.Query(ctx, `SELECT conname, ARRAY(SELECT a.attname FROM unnest(conkey) WITH ORDINALITY k(n,o) JOIN pg_attribute a ON a.attrelid=conrelid AND a.attnum=k.n ORDER BY k.o),
		confrelid::regclass::text,
		ARRAY(SELECT a.attname FROM unnest(confkey) WITH ORDINALITY k(n,o) JOIN pg_attribute a ON a.attrelid=confrelid AND a.attnum=k.n ORDER BY k.o)
		FROM pg_constraint WHERE conrelid=$1::regclass AND contype='f' ORDER BY conname`, rel)
	if err != nil {
		return nil, classify("foreign keys", err)
	}
	if t.ForeignKeys, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (provider.ForeignKeyShape, error) {
		var f provider.ForeignKeyShape
		err := r.Scan(&f.Name, &f.Columns, &f.RefTable, &f.RefColumns)
		if !strings.Contains(f.RefTable, ".") {
			f.RefTable = schema + "." + f.RefTable
		}
		return f, err
	}); err != nil {
		return nil, classify("foreign keys", err)
	}
	rows, err = tx.Query(ctx, `SELECT replace(pg_get_indexdef(indexrelid), $2, '') FROM pg_index WHERE indrelid=$1::regclass AND NOT indisprimary ORDER BY 1`, rel, qi(schema)+".")
	if err != nil {
		return nil, classify("indexes", err)
	}
	if t.Indexes, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, classify("indexes", err)
	}
	rows, err = tx.Query(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=$1::regclass AND contype='c' ORDER BY conname`, rel)
	if err != nil {
		return nil, classify("checks", err)
	}
	if t.Checks, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, classify("checks", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgrelid=$1::regclass AND NOT tgisinternal`, rel).Scan(&t.Triggers); err != nil {
		return nil, classify("triggers", err)
	}
	return t, nil
}

// Ranges returns exact bounds and counts for each table.
func (p *Provider) Ranges(ctx context.Context, c provider.Connection, schema string, tables []provider.RangeRequest) ([]provider.TableRange, error) {
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET statement_timeout = '10min'"); err != nil {
		return nil, classify("session", err)
	}
	out := make([]provider.TableRange, 0, len(tables))
	for _, t := range tables {
		r := provider.TableRange{Table: t.Table, Key: t.Key}
		if t.Key != "" {
			err = conn.QueryRow(ctx, fmt.Sprintf(`SELECT min(%[1]s)::bigint, max(%[1]s)::bigint, count(*) FROM %[2]s`, qi(t.Key), qi(schema, t.Table))).Scan(&r.Min, &r.Max, &r.Rows)
		} else {
			err = conn.QueryRow(ctx, `SELECT count(*) FROM `+qi(schema, t.Table)).Scan(&r.Rows)
		}
		if err != nil {
			return nil, classify("range of "+t.Table, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// transformExpr renders a column mapping as a SQL expression over source alias r.
func transformExpr(m provider.ColumnMap) (string, error) {
	name, arg, err := provider.ParseTransform(m.Transform)
	if err != nil {
		return "", provider.Permanent(err.Error(), nil)
	}
	if m.Source == "" && name != "constant" {
		return "", provider.Permanent("column "+m.Target+": only constant transforms may omit a source column", nil)
	}
	src := "r." + qi(m.Source)
	switch name {
	case "identity":
		return src, nil
	case "lower", "upper":
		return name + "(" + src + "::text)", nil
	case "trim":
		return "btrim(" + src + "::text)", nil
	case "null_if_empty":
		return "NULLIF(btrim(" + src + "::text), '')", nil
	case "hash":
		return "encode(sha256(convert_to(" + src + "::text, 'UTF8')), 'hex')", nil
	case "cast":
		return "(" + src + ")::" + arg, nil
	case "constant":
		return lit(arg) + "::text", nil
	case "coalesce":
		return "COALESCE(" + src + "::text, " + lit(arg) + ")", nil
	}
	return "", provider.Permanent("unsupported transform "+name, nil)
}

func selectList(cols []provider.ColumnMap) (src, dst string, err error) {
	if len(cols) == 0 {
		return "", "", provider.Permanent("mapping has no columns", nil)
	}
	s, d := make([]string, len(cols)), make([]string, len(cols))
	for i, c := range cols {
		if s[i], err = transformExpr(c); err != nil {
			return "", "", err
		}
		d[i] = qi(c.Target)
	}
	return strings.Join(s, ", "), strings.Join(d, ", "), nil
}

func rangeWhere(alias, key string, lo, hi *int64) string {
	if key == "" {
		return "true"
	}
	var w []string
	if lo != nil {
		w = append(w, fmt.Sprintf("%s.%s >= %d", alias, qi(key), *lo))
	}
	if hi != nil {
		w = append(w, fmt.Sprintf("%s.%s < %d", alias, qi(key), *hi))
	}
	if len(w) == 0 {
		return "true"
	}
	return strings.Join(w, " AND ")
}

func (p *Provider) readSource(ctx context.Context, src provider.Connection, req provider.ChunkRequest) ([]byte, error) {
	sel, _, err := selectList(req.Columns)
	if err != nil {
		return nil, err
	}
	conn, _, err := p.connect(ctx, src, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, classify("begin source", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, sessionSettings); err != nil {
		return nil, classify("session settings", err)
	}
	limit := ""
	if req.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d", req.Limit)
	}
	var q string
	if req.Key != "" {
		q = fmt.Sprintf(`COPY (SELECT %s FROM %s AS r WHERE %s ORDER BY r.%s%s) TO STDOUT`, sel, qi(req.SourceSchema, req.SourceTable),
			rangeWhere("r", req.Key, req.Lo, req.Hi), qi(req.Key), limit)
	} else {
		q = fmt.Sprintf(`COPY (SELECT * FROM (SELECT %s FROM %s AS r) x ORDER BY x::text COLLATE "C"%s) TO STDOUT`, sel, qi(req.SourceSchema, req.SourceTable), limit)
	}
	var buf bytes.Buffer
	if _, err := tx.Conn().PgConn().CopyTo(ctx, &buf, q); err != nil {
		return nil, classify("read source range", err)
	}
	return buf.Bytes(), nil
}

// rejectable reports whether a COPY error is about the data (so rows can be isolated).
func rejectable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "22") || strings.HasPrefix(pg.Code, "23"))
}

func pgMessage(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		m := pg.Code + ": " + pg.Message
		if pg.ConstraintName != "" {
			m += " (constraint " + pg.ConstraintName + ")"
		}
		return m
	}
	return err.Error()
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// CopyChunk copies one range idempotently and reconciles it by checksum.
func (p *Provider) CopyChunk(ctx context.Context, src, dst provider.Connection, req provider.ChunkRequest) (*provider.ChunkResult, error) {
	for _, s := range []string{req.SourceSchema, req.TargetSchema} {
		if !userSchema(s) {
			return nil, provider.Permanent("invalid schema name", nil)
		}
	}
	if (req.Key == "") != (req.TargetKey == "") {
		return nil, provider.Permanent("key and target key must both be set or both be empty", nil)
	}
	start := time.Now()
	data, err := p.readSource(ctx, src, req)
	if err != nil {
		return nil, err
	}
	return p.writeChunk(ctx, dst, req, data, start)
}

// writeChunk writes mapped COPY text into the target range and reconciles it.
func (p *Provider) writeChunk(ctx context.Context, dst provider.Connection, req provider.ChunkRequest, data []byte, start time.Time) (*provider.ChunkResult, error) {
	res := &provider.ChunkResult{DryRun: req.DryRun, Rejects: []provider.RejectedRow{}}
	res.SourceMS = time.Since(start).Milliseconds()
	res.SourceSHA = sum(data)
	lines := bytes.SplitAfter(data, []byte{'\n'})
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	// Load protection (CAP-MIG-009): hold the chunk until its rows fit the rate.
	if req.RowsPerSecond > 0 && len(lines) > 0 {
		want := time.Duration(float64(len(lines)) / float64(req.RowsPerSecond) * float64(time.Second))
		if wait := want - time.Since(start); wait > 0 {
			select {
			case <-ctx.Done():
				return nil, provider.Transient("cancelled while throttling", ctx.Err())
			case <-time.After(wait):
			}
			res.ThrottledMS = wait.Milliseconds()
		}
	}
	_, dcols, _ := selectList(req.Columns)
	keyIdx := -1
	for i, c := range req.Columns {
		if req.TargetKey != "" && c.Target == req.TargetKey {
			keyIdx = i
		}
	}
	if req.TargetKey != "" && keyIdx < 0 {
		return nil, provider.Permanent("the target key must be one of the mapped columns", nil)
	}
	tstart := time.Now()
	conn, _, err := p.connect(ctx, dst, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, classify("begin target", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, sessionSettings+"; SET LOCAL lock_timeout='5s'"); err != nil {
		return nil, classify("session settings", err)
	}
	target := qi(req.TargetSchema, req.TargetTable)
	if _, err := tx.Exec(ctx, fmt.Sprintf(`DELETE FROM %s AS x WHERE %s`, target, rangeWhere("x", req.TargetKey, req.Lo, req.Hi))); err != nil {
		return nil, classify("clear target range", err)
	}
	copySQL := fmt.Sprintf(`COPY %s (%s) FROM STDIN`, target, dcols)
	pc := tx.Conn().PgConn()
	accepted := data
	if _, err := tx.Exec(ctx, "SAVEPOINT bulk"); err != nil {
		return nil, classify("savepoint", err)
	}
	if _, err := pc.CopyFrom(ctx, bytes.NewReader(data), copySQL); err != nil {
		if !rejectable(err) {
			return nil, classify("write target range", err)
		}
		if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT bulk"); err != nil {
			return nil, classify("savepoint", err)
		}
		// Isolate refused rows one at a time (CAP-MIG-010).
		var ok bytes.Buffer
		for _, line := range lines {
			if _, err := tx.Exec(ctx, "SAVEPOINT row"); err != nil {
				return nil, classify("savepoint", err)
			}
			if _, err := pc.CopyFrom(ctx, bytes.NewReader(line), copySQL); err != nil {
				if !rejectable(err) {
					return nil, classify("write target row", err)
				}
				if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT row"); err != nil {
					return nil, classify("savepoint", err)
				}
				res.Rejected++
				if len(res.Rejects) < maxRejectsPerChunk {
					fields := strings.Split(strings.TrimRight(string(line), "\n"), "\t")
					key := ""
					if keyIdx >= 0 && keyIdx < len(fields) {
						key = fields[keyIdx]
					}
					row := strings.TrimRight(string(line), "\n")
					if len(row) > 4096 {
						row = strings.ToValidUTF8(row[:4096], "")
					}
					res.Rejects = append(res.Rejects, provider.RejectedRow{Key: key, Reason: pgMessage(err), Row: row})
				}
				continue
			}
			if _, err := tx.Exec(ctx, "RELEASE SAVEPOINT row"); err != nil {
				return nil, classify("savepoint", err)
			}
			ok.Write(line)
		}
		accepted = ok.Bytes()
	}
	res.Rows = int64(len(lines)) - res.Rejected
	res.AcceptedSHA = sum(accepted)
	order := "x." + qi(req.TargetKey)
	if req.TargetKey == "" {
		order = `x::text COLLATE "C"`
	}
	var back bytes.Buffer
	cols := strings.Split(dcols, ", ")
	for i := range cols {
		cols[i] = "x." + cols[i]
	}
	limit := ""
	if req.Limit > 0 {
		limit = fmt.Sprintf(" LIMIT %d", req.Limit)
	}
	q := fmt.Sprintf(`COPY (SELECT %s FROM %s AS x WHERE %s ORDER BY %s%s) TO STDOUT`, strings.Join(cols, ", "), target, rangeWhere("x", req.TargetKey, req.Lo, req.Hi), order, limit)
	if req.TargetKey == "" {
		q = fmt.Sprintf(`COPY (SELECT * FROM (SELECT %s FROM %s AS x) x ORDER BY %s%s) TO STDOUT`, strings.Join(cols, ", "), target, order, limit)
	}
	if _, err := pc.CopyTo(ctx, &back, q); err != nil {
		return nil, classify("re-read target range", err)
	}
	res.TargetSHA = sum(back.Bytes())
	if req.DryRun {
		if err := tx.Rollback(ctx); err != nil {
			return nil, classify("rollback dry run", err)
		}
	} else if err := tx.Commit(ctx); err != nil {
		return nil, classify("commit target range", err)
	}
	res.TargetMS = time.Since(tstart).Milliseconds()
	return res, nil
}

var numericTypes = []string{"smallint", "integer", "bigint", "real", "double precision"}

func isNumeric(t string) bool {
	for _, n := range numericTypes {
		if t == n {
			return true
		}
	}
	return strings.HasPrefix(t, "numeric")
}

// Validate compares counts, numeric aggregates and a random sample of rows.
func (p *Provider) Validate(ctx context.Context, src, dst provider.Connection, tables []provider.ValidateTable) ([]provider.TableValidation, error) {
	sconn, _, err := p.connect(ctx, src, "")
	if err != nil {
		return nil, err
	}
	defer sconn.Close(ctx)
	dconn, _, err := p.connect(ctx, dst, "")
	if err != nil {
		return nil, err
	}
	defer dconn.Close(ctx)
	for _, c := range []*pgx.Conn{sconn, dconn} {
		if _, err := c.Exec(ctx, "SET statement_timeout='10min'; SET TimeZone='UTC'; SET DateStyle='ISO, YMD'; SET extra_float_digits=3; SET bytea_output='hex'"); err != nil {
			return nil, classify("session", err)
		}
	}
	out := []provider.TableValidation{}
	for _, t := range tables {
		v, err := validateTable(ctx, sconn, dconn, t, qi(t.SourceSchema, t.SourceTable), t.SourceSchema, t.SourceTable)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, nil
}

// validateTable compares one table; srel is the source relation on sconn (a staging table
// on the target for rows from another engine).
func validateTable(ctx context.Context, sconn, dconn *pgx.Conn, t provider.ValidateTable, srel, sschema, stable string) (*provider.TableValidation, error) {
	var err error
	v := provider.TableValidation{Table: t.SourceTable, Aggregates: []provider.AggregateCheck{}, SampleMismatches: []string{}, Notes: []string{}}
	drel := qi(t.TargetSchema, t.TargetTable)
	if err := sconn.QueryRow(ctx, `SELECT count(*) FROM `+srel).Scan(&v.SourceRows); err != nil {
		return nil, classify("source count", err)
	}
	if err := dconn.QueryRow(ctx, `SELECT count(*) FROM `+drel).Scan(&v.TargetRows); err != nil {
		return nil, classify("target count", err)
	}
	v.ExpectedRows = v.SourceRows - int64(len(t.Rejected))
	exclude := "true"
	if t.Key != "" && len(t.Rejected) > 0 {
		exclude = fmt.Sprintf("NOT (r.%s::text = ANY(%s))", qi(t.Key), textArray(t.Rejected))
	} else if len(t.Rejected) > 0 {
		v.Notes = append(v.Notes, "aggregates include rejected rows because the table has no key")
	}
	var stypes map[string]string
	if stypes, err = columnTypes(ctx, sconn, sschema, stable); err != nil {
		return nil, err
	}
	for _, c := range t.Columns {
		name, _, _ := provider.ParseTransform(c.Transform)
		if name != "identity" || !isNumeric(stypes[c.Source]) {
			continue
		}
		var s1, s2, s3, d1, d2, d3 *string
		if err := sconn.QueryRow(ctx, fmt.Sprintf(`SELECT sum(r.%[1]s)::text, min(r.%[1]s)::text, max(r.%[1]s)::text FROM %[2]s AS r WHERE %[3]s`, qi(c.Source), srel, exclude)).Scan(&s1, &s2, &s3); err != nil {
			return nil, classify("source aggregates", err)
		}
		if err := dconn.QueryRow(ctx, fmt.Sprintf(`SELECT sum(%[1]s)::text, min(%[1]s)::text, max(%[1]s)::text FROM %[2]s`, qi(c.Target), drel)).Scan(&d1, &d2, &d3); err != nil {
			return nil, classify("target aggregates", err)
		}
		for i, fn := range []string{"sum", "min", "max"} {
			a, b := []*string{s1, s2, s3}[i], []*string{d1, d2, d3}[i]
			v.Aggregates = append(v.Aggregates, provider.AggregateCheck{Column: c.Target, Fn: fn, Source: deref(a), Target: deref(b), Match: numEq(deref(a), deref(b))})
		}
	}
	if t.Key != "" && t.Sample > 0 {
		sel, _, err := selectList(t.Columns)
		if err != nil {
			return nil, err
		}
		rows, err := sconn.Query(ctx, fmt.Sprintf(`SELECT r.%[1]s::text, ROW(%[2]s)::text FROM %[3]s AS r WHERE %[4]s ORDER BY random() LIMIT %[5]d`, qi(t.Key), sel, srel, exclude, t.Sample))
		if err != nil {
			return nil, classify("sample source", err)
		}
		want := map[string]string{}
		var keys []string
		for rows.Next() {
			var k, r string
			if err := rows.Scan(&k, &r); err != nil {
				rows.Close()
				return nil, classify("sample source", err)
			}
			want[k] = r
			keys = append(keys, k)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, classify("sample source", err)
		}
		tcols := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			tcols[i] = "x." + qi(c.Target)
		}
		got := map[string]string{}
		if len(keys) > 0 {
			rows, err = dconn.Query(ctx, fmt.Sprintf(`SELECT x.%s::text, ROW(%s)::text FROM %s AS x WHERE x.%s::text = ANY(%s)`, qi(t.TargetKey), strings.Join(tcols, ", "), drel, qi(t.TargetKey), textArray(keys)))
			if err != nil {
				return nil, classify("sample target", err)
			}
			for rows.Next() {
				var k, r string
				if err := rows.Scan(&k, &r); err != nil {
					rows.Close()
					return nil, classify("sample target", err)
				}
				got[k] = r
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, classify("sample target", err)
			}
		}
		v.Sampled = len(keys)
		for _, k := range keys {
			if got[k] != want[k] {
				v.SampleMismatches = append(v.SampleMismatches, k)
			}
		}
	} else if t.Sample > 0 {
		v.Notes = append(v.Notes, "sampled comparison needs a key column; skipped")
	}
	v.OK = v.TargetRows == v.ExpectedRows && len(v.SampleMismatches) == 0
	for _, a := range v.Aggregates {
		v.OK = v.OK && a.Match
	}
	return &v, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// numEq compares numeric text, ignoring trailing fractional zeros (10.50 == 10.5).
func numEq(a, b string) bool {
	norm := func(s string) string {
		if strings.Contains(s, ".") && !strings.ContainsAny(s, "eE") {
			s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
		}
		return s
	}
	return norm(a) == norm(b)
}

func textArray(vals []string) string {
	q := make([]string, len(vals))
	for i, v := range vals {
		q[i] = lit(v)
	}
	return "ARRAY[" + strings.Join(q, ",") + "]::text[]"
}

func columnTypes(ctx context.Context, conn *pgx.Conn, schema, table string) (map[string]string, error) {
	rows, err := conn.Query(ctx, `SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid=$1::regclass AND attnum>0 AND NOT attisdropped`, qi(schema, table))
	if err != nil {
		return nil, classify("column types", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, t string
		if err := rows.Scan(&n, &t); err != nil {
			return nil, classify("column types", err)
		}
		out[n] = t
	}
	return out, rows.Err()
}

// ClearRange deletes migrated target rows (rollback).
func (p *Provider) ClearRange(ctx context.Context, dst provider.Connection, schema, table, key string, lo, hi *int64) (int64, error) {
	if !userSchema(schema) {
		return 0, provider.Permanent("invalid schema name", nil)
	}
	conn, _, err := p.connect(ctx, dst, "")
	if err != nil {
		return 0, err
	}
	defer conn.Close(ctx)
	tag, err := conn.Exec(ctx, fmt.Sprintf(`DELETE FROM %s AS x WHERE %s`, qi(schema, table), rangeWhere("x", key, lo, hi)))
	if err != nil {
		return 0, classify("clear range", err)
	}
	return tag.RowsAffected(), nil
}
