package mysql

// MySQL as the source of a migration into PostgreSQL (CAP-MIG-020). The schema is reported
// with column types translated to PostgreSQL, and rows are read in key order and rendered
// as PostgreSQL COPY text; a PostgreSQL RowSink stages, maps, writes and validates them.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

var _ provider.RowSource = (*Provider)(nil)

var (
	objRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,63}$`)
	numericRe = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`)
	precRe    = regexp.MustCompile(`\((\d+)(,(\d+))?\)`)
)

func bq(names ...string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = "`" + strings.ReplaceAll(n, "`", "``") + "`"
	}
	return strings.Join(out, ".")
}

func pq(n string) string { return `"` + strings.ReplaceAll(n, `"`, `""`) + `"` }

// pgType translates a MySQL column type. note is set when the meaning changes.
func pgType(dataType, columnType string) (typ, note string, binary bool) {
	unsigned := strings.Contains(columnType, "unsigned")
	prec := precRe.FindString(columnType)
	switch dataType {
	case "tinyint":
		if strings.HasPrefix(columnType, "tinyint(1)") {
			return "boolean", "tinyint(1) becomes boolean", false
		}
		return "smallint", "", false
	case "smallint":
		if unsigned {
			return "integer", "", false
		}
		return "smallint", "", false
	case "mediumint":
		return "integer", "", false
	case "int", "integer":
		if unsigned {
			return "bigint", "", false
		}
		return "integer", "", false
	case "bigint":
		if unsigned {
			return "numeric(20,0)", "bigint unsigned becomes numeric(20,0)", false
		}
		return "bigint", "", false
	case "decimal", "numeric":
		return "numeric" + prec, "", false
	case "float":
		return "real", "", false
	case "double", "real":
		return "double precision", "", false
	case "char":
		return "character varying" + prec, "char becomes varchar (MySQL strips trailing spaces)", false
	case "varchar":
		return "character varying" + prec, "", false
	case "tinytext", "text", "mediumtext", "longtext":
		return "text", "", false
	case "enum", "set":
		return "text", dataType + " becomes text; its allowed values are not enforced", false
	case "json":
		return "jsonb", "", false
	case "date":
		return "date", "", false
	case "datetime":
		return "timestamp without time zone", "", false
	case "timestamp":
		return "timestamp with time zone", "", false
	case "time":
		return "time without time zone", "time values outside 00:00-24:00 are rejected", false
	case "year":
		return "smallint", "year becomes smallint", false
	case "binary", "varbinary", "tinyblob", "blob", "mediumblob", "longblob", "bit":
		return "bytea", "", true
	}
	return "bytea", dataType + " has no PostgreSQL equivalent and is copied as raw bytes", true
}

type colInfo struct {
	name, dataType, columnType string
	pg                         string
	binary                     bool
}

func columns(ctx context.Context, d *sql.DB, schema, table string) ([]colInfo, error) {
	rows, err := d.QueryContext(ctx, `SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? ORDER BY ORDINAL_POSITION`, schema, table)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	var out []colInfo
	for rows.Next() {
		var c colInfo
		if err := rows.Scan(&c.name, &c.dataType, &c.columnType); err != nil {
			return nil, classify(err)
		}
		c.pg, _, c.binary = pgType(c.dataType, c.columnType)
		out = append(out, c)
	}
	return out, rows.Err()
}

func pgDefault(def sql.NullString, extra, pg string) string {
	if !def.Valid {
		return ""
	}
	v := def.String
	switch {
	case strings.EqualFold(v, "CURRENT_TIMESTAMP") || strings.HasPrefix(strings.ToUpper(v), "CURRENT_TIMESTAMP("):
		return "now()"
	case strings.Contains(extra, "DEFAULT_GENERATED"):
		return "" // an expression default; not translated
	case pg == "boolean" && (v == "0" || v == "1"):
		return map[string]string{"0": "false", "1": "true"}[v]
	case numericRe.MatchString(v) && pg != "text" && !strings.HasPrefix(pg, "character varying"):
		return v
	case pg == "text" || strings.HasPrefix(pg, "character varying") || pg == "date" || pg == "timestamp without time zone" || pg == "time without time zone":
		return "'" + strings.ReplaceAll(v, "'", "''") + "'"
	}
	return ""
}

// Snapshot reports the schema with PostgreSQL types.
func (p *Provider) Snapshot(ctx context.Context, c provider.Connection, schema string) (*provider.SchemaSnapshot, error) {
	if !objRe.MatchString(schema) || system[strings.ToLower(schema)] {
		return nil, provider.Permanent("invalid schema name", nil)
	}
	d, _, err := open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	s := &provider.SchemaSnapshot{Schema: schema, Engine: "mysql", Tables: []provider.TableShape{}, Extensions: []string{}, Unsupported: []string{}}
	if err := d.QueryRowContext(ctx, `SELECT VERSION()`).Scan(&s.ServerVersion); err != nil {
		return nil, classify(err)
	}
	s.ServerVersion = "MySQL " + s.ServerVersion
	var cipherName, cipher string
	if err := d.QueryRowContext(ctx, `SHOW SESSION STATUS LIKE 'Ssl_cipher'`).Scan(&cipherName, &cipher); err == nil {
		s.Transport = &provider.Transport{Encrypted: cipher != "", Cipher: cipher}
	}
	var charset string
	err = d.QueryRowContext(ctx, `SELECT DEFAULT_CHARACTER_SET_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=?`, schema).Scan(&charset)
	if err == sql.ErrNoRows {
		return s, nil
	} else if err != nil {
		return nil, classify(err)
	}
	s.Exists = true
	if !strings.HasPrefix(charset, "utf8") {
		s.Translations = append(s.Translations, "schema character set "+charset+" is converted to UTF8")
	}
	q := func(query string, args ...any) (*sql.Rows, error) {
		rows, err := d.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, classify(err)
		}
		return rows, nil
	}
	rows, err := q(`SELECT TABLE_NAME, TABLE_TYPE, COALESCE(TABLE_ROWS,0), COALESCE(DATA_LENGTH,0)+COALESCE(INDEX_LENGTH,0) FROM information_schema.TABLES WHERE TABLE_SCHEMA=? ORDER BY TABLE_NAME`, schema)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t provider.TableShape
		var kind string
		if err := rows.Scan(&t.Name, &kind, &t.RowEstimate, &t.SizeBytes); err != nil {
			rows.Close()
			return nil, classify(err)
		}
		if kind != "BASE TABLE" {
			s.Unsupported = append(s.Unsupported, "view "+t.Name)
			continue
		}
		t.Columns, t.PrimaryKey, t.ForeignKeys, t.Indexes, t.Checks = []provider.ColumnShape{}, []string{}, []provider.ForeignKeyShape{}, []string{}, []string{}
		s.Tables = append(s.Tables, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range s.Tables {
		t := &s.Tables[i]
		if !objRe.MatchString(t.Name) {
			return nil, provider.Business("table name %q cannot be migrated", t.Name)
		}
		if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+bq(schema, t.Name)).Scan(&t.Rows); err != nil {
			return nil, classify(err)
		}
		cr, err := q(`SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT, EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? ORDER BY ORDINAL_POSITION`, schema, t.Name)
		if err != nil {
			return nil, err
		}
		for cr.Next() {
			var name, dt, ct, nullable, extra string
			var def sql.NullString
			if err := cr.Scan(&name, &dt, &ct, &nullable, &def, &extra); err != nil {
				cr.Close()
				return nil, classify(err)
			}
			typ, note, _ := pgType(dt, ct)
			col := provider.ColumnShape{Name: name, Type: typ, Nullable: nullable == "YES"}
			switch {
			case strings.Contains(extra, "auto_increment"):
				col.Identity = "by_default"
			case strings.Contains(extra, "GENERATED") && !strings.Contains(extra, "DEFAULT_GENERATED"):
				col.Generated = true
			default:
				col.Default = pgDefault(def, extra, typ)
				if def.Valid && col.Default == "" {
					s.Translations = append(s.Translations, fmt.Sprintf("%s.%s: default %q is not translated", t.Name, name, def.String))
				}
			}
			if note != "" {
				s.Translations = append(s.Translations, fmt.Sprintf("%s.%s: %s", t.Name, name, note))
			}
			t.Columns = append(t.Columns, col)
		}
		cr.Close()
		if err := cr.Err(); err != nil {
			return nil, err
		}
		kr, err := q(`SELECT CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE
			WHERE TABLE_SCHEMA=? AND TABLE_NAME=? ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION`, schema, t.Name)
		if err != nil {
			return nil, err
		}
		fks := map[string]*provider.ForeignKeyShape{}
		var fkOrder []string
		for kr.Next() {
			var cn, col string
			var rs, rt, rc sql.NullString
			if err := kr.Scan(&cn, &col, &rs, &rt, &rc); err != nil {
				kr.Close()
				return nil, classify(err)
			}
			switch {
			case cn == "PRIMARY":
				t.PrimaryKey = append(t.PrimaryKey, col)
			case rt.Valid:
				fk := fks[cn]
				if fk == nil {
					fk = &provider.ForeignKeyShape{Name: cn, RefTable: rs.String + "." + rt.String}
					fks[cn] = fk
					fkOrder = append(fkOrder, cn)
				}
				fk.Columns = append(fk.Columns, col)
				fk.RefColumns = append(fk.RefColumns, rc.String)
			}
		}
		kr.Close()
		if err := kr.Err(); err != nil {
			return nil, err
		}
		for _, n := range fkOrder {
			t.ForeignKeys = append(t.ForeignKeys, *fks[n])
		}
		ir, err := q(`SELECT INDEX_NAME, NON_UNIQUE, COLUMN_NAME, SUB_PART FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND INDEX_NAME<>'PRIMARY'
			ORDER BY INDEX_NAME, SEQ_IN_INDEX`, schema, t.Name)
		if err != nil {
			return nil, err
		}
		type ix struct {
			unique bool
			cols   []string
			skip   string
		}
		idx := map[string]*ix{}
		var names []string
		for ir.Next() {
			var name string
			var nonUnique int
			var col sql.NullString
			var sub sql.NullInt64
			if err := ir.Scan(&name, &nonUnique, &col, &sub); err != nil {
				ir.Close()
				return nil, classify(err)
			}
			x := idx[name]
			if x == nil {
				x = &ix{unique: nonUnique == 0}
				idx[name] = x
				names = append(names, name)
			}
			switch {
			case !col.Valid:
				x.skip = "an expression index"
			case sub.Valid:
				x.skip = "a prefix index"
			default:
				x.cols = append(x.cols, pq(col.String))
			}
		}
		ir.Close()
		if err := ir.Err(); err != nil {
			return nil, classify(err)
		}
		for _, name := range names {
			x := idx[name]
			if x.skip != "" {
				s.Translations = append(s.Translations, fmt.Sprintf("%s: index %s is %s and is not translated", t.Name, name, x.skip))
				continue
			}
			pgName := t.Name + "_" + name
			if len(pgName) > 63 {
				pgName = pgName[:63]
			}
			u := ""
			if x.unique {
				u = "UNIQUE "
			}
			t.Indexes = append(t.Indexes, fmt.Sprintf("CREATE %sINDEX %s ON %s.%s USING btree (%s)", u, pq(pgName), pq(schema), pq(t.Name), strings.Join(x.cols, ", ")))
		}
		var checks int
		_ = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND CONSTRAINT_TYPE='CHECK'`, schema, t.Name).Scan(&checks)
		if checks > 0 {
			s.Translations = append(s.Translations, fmt.Sprintf("%s: %d check constraint(s) are not translated", t.Name, checks))
		}
		if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA=? AND EVENT_OBJECT_TABLE=?`, schema, t.Name).Scan(&t.Triggers); err != nil {
			return nil, classify(err)
		}
		if t.Triggers > 0 {
			s.Unsupported = append(s.Unsupported, fmt.Sprintf("%d trigger(s) on %s", t.Triggers, t.Name))
		}
	}
	var routines int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=?`, schema).Scan(&routines); err != nil {
		return nil, classify(err)
	}
	if routines > 0 {
		s.Unsupported = append(s.Unsupported, fmt.Sprintf("%d stored routine(s)", routines))
	}
	sort.Strings(s.Translations)
	return s, nil
}

// Ranges reports min, max and count of each table's integer key.
func (p *Provider) Ranges(ctx context.Context, c provider.Connection, schema string, tables []provider.RangeRequest) ([]provider.TableRange, error) {
	if !objRe.MatchString(schema) {
		return nil, provider.Permanent("invalid schema name", nil)
	}
	d, _, err := open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	out := make([]provider.TableRange, 0, len(tables))
	for _, t := range tables {
		if !objRe.MatchString(t.Table) || (t.Key != "" && !objRe.MatchString(t.Key)) {
			return nil, provider.Permanent("invalid table or key name", nil)
		}
		r := provider.TableRange{Table: t.Table, Key: t.Key}
		if t.Key != "" {
			var lo, hi sql.NullInt64
			err = d.QueryRowContext(ctx, fmt.Sprintf("SELECT MIN(%[1]s), MAX(%[1]s), COUNT(*) FROM %[2]s", bq(t.Key), bq(schema, t.Table))).Scan(&lo, &hi, &r.Rows)
			if lo.Valid {
				r.Min, r.Max = &lo.Int64, &hi.Int64
			}
		} else {
			err = d.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+bq(schema, t.Table)).Scan(&r.Rows)
		}
		if err != nil {
			return nil, classify(err)
		}
		out = append(out, r)
	}
	return out, nil
}

// copyEscape renders a value for PostgreSQL COPY text.
func copyEscape(b []byte) []byte {
	var out bytes.Buffer
	for _, ch := range b {
		switch ch {
		case '\\':
			out.WriteString(`\\`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		default:
			out.WriteByte(ch)
		}
	}
	return out.Bytes()
}

// ReadRows reads one range in a consistent snapshot, as COPY text.
func (p *Provider) ReadRows(ctx context.Context, c provider.Connection, req provider.RowRead) (*provider.RowBatch, error) {
	if !objRe.MatchString(req.Schema) || !objRe.MatchString(req.Table) || (req.Key != "" && !objRe.MatchString(req.Key)) {
		return nil, provider.Permanent("invalid schema, table or key name", nil)
	}
	d, _, err := open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	all, err := columns(ctx, d, req.Schema, req.Table)
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, provider.WithCode(provider.Business("table %s.%s not found", req.Schema, req.Table), provider.CodeNotFound)
	}
	byName := map[string]colInfo{}
	for _, ci := range all {
		byName[ci.name] = ci
	}
	want := req.Columns
	if len(want) == 0 {
		for _, ci := range all {
			want = append(want, ci.name)
		}
	}
	batch := &provider.RowBatch{}
	sel := make([]string, len(want))
	cols := make([]colInfo, len(want))
	for i, n := range want {
		ci, ok := byName[n]
		if !ok {
			return nil, provider.Permanent("unknown source column "+n, nil)
		}
		cols[i] = ci
		batch.Columns, batch.Types = append(batch.Columns, n), append(batch.Types, ci.pg)
		switch {
		case ci.dataType == "timestamp":
			sel[i] = "DATE_FORMAT(" + bq(n) + ", '%Y-%m-%d %H:%i:%s.%f+00')"
		case ci.dataType == "datetime":
			sel[i] = "DATE_FORMAT(" + bq(n) + ", '%Y-%m-%d %H:%i:%s.%f')"
		default:
			sel[i] = bq(n)
		}
	}
	q := "SELECT " + strings.Join(sel, ", ") + " FROM " + bq(req.Schema, req.Table)
	var where []string
	if req.Key != "" {
		if req.Lo != nil {
			where = append(where, fmt.Sprintf("%s >= %d", bq(req.Key), *req.Lo))
		}
		if req.Hi != nil {
			where = append(where, fmt.Sprintf("%s < %d", bq(req.Key), *req.Hi))
		}
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	if req.Key != "" {
		q += " ORDER BY " + bq(req.Key)
	}
	if req.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", req.Limit)
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		return nil, classify(err)
	}
	defer conn.Close()
	// UTC for TIMESTAMP columns; a read-only consistent snapshot for the whole read.
	if _, err := conn.ExecContext(ctx, "SET SESSION time_zone='+00:00'"); err != nil {
		return nil, classify(err)
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, classify(err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	var buf bytes.Buffer
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, classify(err)
		}
		for i, v := range vals {
			if i > 0 {
				buf.WriteByte('\t')
			}
			switch {
			case v == nil:
				buf.WriteString(`\N`)
			case cols[i].binary:
				buf.WriteString(`\\x` + hex.EncodeToString(v))
			default:
				buf.Write(copyEscape(v))
			}
		}
		buf.WriteByte('\n')
		batch.Rows++
	}
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	batch.Copy = buf.Bytes()
	return batch, nil
}
