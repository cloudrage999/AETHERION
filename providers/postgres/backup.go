package postgres

// Database-aware logical backups and restores (CAP-BDR-006/009, DAT-006).
//
// A backup is one REPEATABLE READ, READ ONLY transaction over the selected schemas, so the
// set is application consistent. The artifact is a gzip'd tar:
//
//	ddl/<schema>.pre.json   enums, sequences, tables (columns, defaults, identity, generated)
//	data/<schema>/<t>.copy  canonical COPY text, ordered by the row's text in the C collation
//	ddl/<schema>.post.json  constraints, indexes, sequence values and ownership, views
//	ddl/<schema>.fk.json    foreign keys (applied after every schema is loaded)
//	manifest.json           versioned manifest with per-table row counts and SHA-256
//
// Restores run in one transaction into schemas that must not exist yet, then re-read every
// table the same canonical way so the caller can compare checksums with the manifest.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

var _ provider.Backuper = (*Provider)(nil)

const sessionSettings = `SET LOCAL TimeZone='UTC'; SET LOCAL DateStyle='ISO, YMD'; SET LOCAL IntervalStyle='postgres';
	SET LOCAL extra_float_digits=3; SET LOCAL bytea_output='hex'; SET LOCAL statement_timeout='15min'`

// BackupLimitations documents what logical backups do not capture (CAP-BDR-016).
var BackupLimitations = []string{
	"Functions, procedures and triggers are not included; recreate them from source control.",
	"Row-level security policies, grants, ownership and comments are not included.",
	"Extensions are listed as dependencies but not installed by a restore.",
	"Partitioned tables, materialized views, foreign tables, domains and composite types are refused rather than half-copied.",
	"Cross-schema references keep the original schema name when a schema is restored under a new name.",
	"Large objects (pg_largeobject) are not included.",
}

type tableMeta struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
}

type preDDL struct {
	Statements []string    `json:"statements"`
	Tables     []tableMeta `json:"tables"`
}

func userSchema(s string) bool {
	return s != "" && len(s) <= 63 && !strings.HasPrefix(s, "pg_") && s != "information_schema"
}

// Backup writes a logical backup of the selected schemas to w.
func (p *Provider) Backup(ctx context.Context, c provider.Connection, req provider.BackupRequest, w io.Writer) (*provider.BackupManifest, error) {
	if len(req.Schemas) == 0 {
		return nil, provider.Permanent("no schemas selected", nil)
	}
	for _, s := range req.Schemas {
		if !userSchema(s) || strings.HasPrefix(s, provider.ScratchPrefix) {
			return nil, provider.Permanent("schema "+s+" cannot be backed up", nil)
		}
	}
	conn, pc, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, classify("begin snapshot", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, sessionSettings); err != nil {
		return nil, classify("session settings", err)
	}
	m := &provider.BackupManifest{FormatVersion: provider.BackupFormatVersion, Engine: "postgresql", Database: pc.database,
		Consistency: provider.ConsistencyApplication, Objects: map[string]int{},
		ConsistencyNote: "single REPEATABLE READ snapshot across every selected schema", Limitations: slices.Clone(BackupLimitations)}
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'), now()`).Scan(&m.ServerVersion, &m.SnapshotAt); err != nil {
		return nil, classify("server version", err)
	}
	m.Dependencies.MinServerVersion = strings.Fields(m.ServerVersion)[0]
	rows, err := tx.Query(ctx, `SELECT extname FROM pg_extension WHERE extname <> 'plpgsql' ORDER BY 1`)
	if err != nil {
		return nil, classify("extensions", err)
	}
	m.Dependencies.Extensions, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, classify("extensions", err)
	}
	m.Dependencies.ExternalSchemas = []string{}
	m.Schemas = slices.Clone(req.Schemas)

	tmp, err := os.MkdirTemp("", "aeth-backup-")
	if err != nil {
		return nil, provider.Transient("temp dir", err)
	}
	defer os.RemoveAll(tmp)
	type entry struct{ name, file string }
	var pre, data, post, fks []entry
	writeJSON := func(name string, v any) (entry, error) {
		f := path.Join(tmp, strings.ReplaceAll(name, "/", "_"))
		b, _ := json.Marshal(v)
		return entry{name, f}, os.WriteFile(f, b, 0o600)
	}
	for _, schema := range req.Schemas {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&exists); err != nil {
			return nil, classify("schema lookup", err)
		}
		if !exists {
			return nil, provider.WithCode(provider.Permanent("schema "+schema+" does not exist", nil), provider.CodeNotFound)
		}
		if _, err := tx.Exec(ctx, "SET LOCAL search_path = "+qi(schema)); err != nil {
			return nil, classify("search_path", err)
		}
		sp, sd, spost, sfk, err := p.backupSchema(ctx, tx, schema, tmp, m)
		if err != nil {
			return nil, err
		}
		e, err := writeJSON("ddl/"+schema+".pre.json", sp)
		if err != nil {
			return nil, provider.Transient("write", err)
		}
		pre = append(pre, e)
		for _, d := range sd {
			data = append(data, entry{d[0], d[1]})
		}
		if e, err = writeJSON("ddl/"+schema+".post.json", spost); err != nil {
			return nil, provider.Transient("write", err)
		}
		post = append(post, e)
		if e, err = writeJSON("ddl/"+schema+".fk.json", sfk); err != nil {
			return nil, provider.Transient("write", err)
		}
		fks = append(fks, e)
	}
	slices.Sort(m.Dependencies.ExternalSchemas)
	m.Dependencies.ExternalSchemas = slices.Compact(m.Dependencies.ExternalSchemas)
	man, err := writeJSON("manifest.json", m)
	if err != nil {
		return nil, provider.Transient("write", err)
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, group := range [][]entry{pre, data, post, fks, {man}} {
		for _, e := range group {
			if err := addFile(tw, e.name, e.file); err != nil {
				return nil, provider.Transient("write archive", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, provider.Transient("write archive", err)
	}
	if err := gz.Close(); err != nil {
		return nil, provider.Transient("write archive", err)
	}
	return m, nil
}

func addFile(tw *tar.Writer, name, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

type countingHash struct {
	h    interface{ Write([]byte) (int, error) }
	rows int64
}

func (c *countingHash) Write(b []byte) (int, error) {
	c.rows += int64(bytes.Count(b, []byte{'\n'}))
	return c.h.Write(b)
}

// canonicalCopy is the deterministic COPY used for both backup data and verification.
func canonicalCopy(schema, table string, cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = qi(c)
	}
	return fmt.Sprintf(`COPY (SELECT %s FROM %s AS r ORDER BY r::text COLLATE "C") TO STDOUT`, strings.Join(q, ", "), qi(schema, table))
}

func (p *Provider) backupSchema(ctx context.Context, tx pgx.Tx, schema, tmp string, m *provider.BackupManifest) (preDDL, [][2]string, []string, []string, error) {
	pre := preDDL{Statements: []string{}, Tables: []tableMeta{}}
	post, fks := []string{}, []string{}
	var data [][2]string
	fail := func(what string, err error) (preDDL, [][2]string, []string, []string, error) {
		return pre, nil, nil, nil, classify(what, err)
	}
	// Refuse objects that a logical copy would get wrong.
	var unsupported []string
	rows, err := tx.Query(ctx, `
		SELECT 'table ' || c.relname || ' (' || CASE c.relkind WHEN 'p' THEN 'partitioned' WHEN 'm' THEN 'materialized view' ELSE 'foreign table' END || ')'
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('p','m','f')
		UNION ALL
		SELECT 'type ' || t.typname FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace
		WHERE n.nspname=$1 AND (t.typtype='d' OR (t.typtype='c' AND EXISTS (SELECT 1 FROM pg_class c WHERE c.oid=t.typrelid AND c.relkind='c')))
		UNION ALL
		SELECT 'inherited table ' || c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1`, schema)
	if err != nil {
		return fail("inspect", err)
	}
	if unsupported, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fail("inspect", err)
	}
	if len(unsupported) > 0 {
		return pre, nil, nil, nil, provider.WithCode(provider.Permanent(fmt.Sprintf("schema %s contains objects a logical backup cannot reproduce faithfully: %s",
			schema, strings.Join(unsupported, ", ")), nil), provider.CodeInvalid)
	}
	var nfunc, ntrig int
	_ = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1),
		(SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT t.tgisinternal)`, schema).Scan(&nfunc, &ntrig)
	if nfunc+ntrig > 0 {
		m.Limitations = append(m.Limitations, fmt.Sprintf("schema %s: %d functions and %d triggers were not included", schema, nfunc, ntrig))
	}

	// Enums.
	rows, err = tx.Query(ctx, `SELECT t.typname, array_agg(e.enumlabel ORDER BY e.enumsortorder) FROM pg_type t JOIN pg_enum e ON e.enumtypid=t.oid
		JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname=$1 GROUP BY t.typname, t.oid ORDER BY t.oid`, schema)
	if err != nil {
		return fail("enums", err)
	}
	for rows.Next() {
		var name string
		var labels []string
		if err := rows.Scan(&name, &labels); err != nil {
			rows.Close()
			return fail("enums", err)
		}
		q := make([]string, len(labels))
		for i, l := range labels {
			q[i] = "'" + strings.ReplaceAll(l, "'", "''") + "'"
		}
		pre.Statements = append(pre.Statements, fmt.Sprintf("CREATE TYPE %s AS ENUM (%s)", qi(name), strings.Join(q, ", ")))
		m.Objects["enums"]++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fail("enums", err)
	}

	// Free-standing sequences (identity sequences come with their columns).
	type seq struct {
		name, typ              string
		start, inc, minv, maxv int64
		cycle                  bool
	}
	rows, err = tx.Query(ctx, `SELECT c.relname, format_type(s.seqtypid, NULL), s.seqstart, s.seqincrement, s.seqmin, s.seqmax, s.seqcycle
		FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname=$1 AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid=c.oid AND d.deptype='i') ORDER BY c.oid`, schema)
	if err != nil {
		return fail("sequences", err)
	}
	var seqs []seq
	for rows.Next() {
		var s seq
		if err := rows.Scan(&s.name, &s.typ, &s.start, &s.inc, &s.minv, &s.maxv, &s.cycle); err != nil {
			rows.Close()
			return fail("sequences", err)
		}
		seqs = append(seqs, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fail("sequences", err)
	}
	for _, s := range seqs {
		cyc := "NO CYCLE"
		if s.cycle {
			cyc = "CYCLE"
		}
		pre.Statements = append(pre.Statements, fmt.Sprintf("CREATE SEQUENCE %s AS %s INCREMENT BY %d MINVALUE %d MAXVALUE %d START WITH %d %s",
			qi(s.name), s.typ, s.inc, s.minv, s.maxv, s.start, cyc))
		var last int64
		var called bool
		if err := tx.QueryRow(ctx, `SELECT last_value, is_called FROM `+qi(schema, s.name)).Scan(&last, &called); err != nil {
			return fail("sequence value", err)
		}
		post = append(post, fmt.Sprintf("SELECT setval(%s, %d, %t)", lit(qi(s.name)), last, called))
		m.Objects["sequences"]++
	}
	// Sequence ownership (serial columns).
	rows, err = tx.Query(ctx, `SELECT s.relname, t.relname, a.attname FROM pg_depend d
		JOIN pg_class s ON s.oid=d.objid AND s.relkind='S' JOIN pg_class t ON t.oid=d.refobjid
		JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=d.refobjsubid JOIN pg_namespace n ON n.oid=s.relnamespace
		WHERE n.nspname=$1 AND d.deptype='a' AND t.relnamespace=s.relnamespace ORDER BY s.oid`, schema)
	if err != nil {
		return fail("sequence ownership", err)
	}
	for rows.Next() {
		var s, t, a string
		if err := rows.Scan(&s, &t, &a); err != nil {
			rows.Close()
			return fail("sequence ownership", err)
		}
		post = append(post, fmt.Sprintf("ALTER SEQUENCE %s OWNED BY %s.%s", qi(s), qi(t), qi(a)))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fail("sequence ownership", err)
	}

	// Tables.
	type tbl struct {
		oid  uint32
		name string
	}
	rows, err = tx.Query(ctx, `SELECT c.oid, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind='r' ORDER BY c.oid`, schema)
	if err != nil {
		return fail("tables", err)
	}
	var tables []tbl
	for rows.Next() {
		var t tbl
		if err := rows.Scan(&t.oid, &t.name); err != nil {
			rows.Close()
			return fail("tables", err)
		}
		tables = append(tables, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fail("tables", err)
	}
	for _, t := range tables {
		rows, err := tx.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(d.adbin, d.adrelid), a.attidentity::text, a.attgenerated::text
			FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
			WHERE a.attrelid=$1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, t.oid)
		if err != nil {
			return fail("columns", err)
		}
		var defs, copyCols, identity []string
		for rows.Next() {
			var name, typ, ident, gen string
			var notnull bool
			var def *string
			if err := rows.Scan(&name, &typ, &notnull, &def, &ident, &gen); err != nil {
				rows.Close()
				return fail("columns", err)
			}
			d := qi(name) + " " + typ
			switch {
			case gen == "s" && def != nil:
				d += " GENERATED ALWAYS AS (" + *def + ") STORED"
			case ident == "a":
				d += " GENERATED ALWAYS AS IDENTITY"
			case ident == "d":
				d += " GENERATED BY DEFAULT AS IDENTITY"
			case def != nil:
				d += " DEFAULT " + *def
			}
			if notnull {
				d += " NOT NULL"
			}
			defs = append(defs, d)
			if gen != "s" {
				copyCols = append(copyCols, name)
			}
			if ident != "" {
				identity = append(identity, name)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fail("columns", err)
		}
		if len(copyCols) == 0 {
			return pre, nil, nil, nil, provider.Permanent("table "+t.name+" has no copyable columns", nil)
		}
		pre.Statements = append(pre.Statements, fmt.Sprintf("CREATE TABLE %s (%s)", qi(t.name), strings.Join(defs, ", ")))
		pre.Tables = append(pre.Tables, tableMeta{Name: t.name, Columns: copyCols})
		// Data: canonical COPY into a temp file while hashing and counting rows.
		file := path.Join(tmp, fmt.Sprintf("data_%d", t.oid))
		f, err := os.Create(file)
		if err != nil {
			return pre, nil, nil, nil, provider.Transient("temp file", err)
		}
		h := sha256.New()
		ch := &countingHash{h: h}
		_, err = tx.Conn().PgConn().CopyTo(ctx, io.MultiWriter(f, ch), canonicalCopy(schema, t.name, copyCols))
		f.Close()
		if err != nil {
			return fail("copy "+t.name, err)
		}
		data = append(data, [2]string{"data/" + schema + "/" + t.name + ".copy", file})
		m.Tables = append(m.Tables, provider.TableManifest{Schema: schema, Name: t.name, Rows: ch.rows, SHA256: hex.EncodeToString(h.Sum(nil)), Columns: copyCols})
		// Identity sequence positions.
		for _, col := range identity {
			var called bool
			seqName := ""
			if err := tx.QueryRow(ctx, `SELECT pg_get_serial_sequence($1, $2)`, qi(schema, t.name), col).Scan(&seqName); err != nil || seqName == "" {
				continue
			}
			var lv int64
			if err := tx.QueryRow(ctx, `SELECT last_value, is_called FROM `+seqName).Scan(&lv, &called); err != nil {
				return fail("identity sequence", err)
			}
			post = append(post, fmt.Sprintf("SELECT setval(pg_get_serial_sequence(%s, %s), %d, %t)", lit(qi(t.name)), lit(col), lv, called))
		}
		// Constraints (NOT NULL is part of the column; foreign keys come last).
		crow, err := tx.Query(ctx, `SELECT conname, pg_get_constraintdef(oid, true), contype::text, confrelid::regclass::text,
				(SELECT nspname FROM pg_namespace WHERE oid=(SELECT relnamespace FROM pg_class WHERE oid=confrelid))
			FROM pg_constraint WHERE conrelid=$1 AND contype IN ('p','u','c','x','f') ORDER BY CASE contype WHEN 'p' THEN 0 WHEN 'u' THEN 1 ELSE 2 END, oid`, t.oid)
		if err != nil {
			return fail("constraints", err)
		}
		for crow.Next() {
			var name, def, typ string
			var ref, refSchema *string
			if err := crow.Scan(&name, &def, &typ, &ref, &refSchema); err != nil {
				crow.Close()
				return fail("constraints", err)
			}
			stmt := fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s %s", qi(t.name), qi(name), def)
			if typ == "f" {
				fks = append(fks, stmt)
				if refSchema != nil && !slices.Contains(m.Schemas, *refSchema) && *refSchema != schema {
					m.Dependencies.ExternalSchemas = append(m.Dependencies.ExternalSchemas, *refSchema)
				}
			} else {
				post = append(post, stmt)
			}
			m.Objects["constraints"]++
		}
		crow.Close()
		if err := crow.Err(); err != nil {
			return fail("constraints", err)
		}
		// Indexes that do not back a constraint.
		irow, err := tx.Query(ctx, `SELECT pg_get_indexdef(i.indexrelid) FROM pg_index i WHERE i.indrelid=$1
			AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid=i.indexrelid) ORDER BY i.indexrelid`, t.oid)
		if err != nil {
			return fail("indexes", err)
		}
		for irow.Next() {
			var def string
			if err := irow.Scan(&def); err != nil {
				irow.Close()
				return fail("indexes", err)
			}
			for _, q := range []string{qi(schema) + ".", schema + "."} {
				def = strings.Replace(def, " ON ONLY "+q, " ON ONLY ", 1)
				def = strings.Replace(def, " ON "+q, " ON ", 1)
			}
			post = append(post, def)
			m.Objects["indexes"]++
		}
		irow.Close()
		if err := irow.Err(); err != nil {
			return fail("indexes", err)
		}
	}
	// Views in creation order.
	rows, err = tx.Query(ctx, `SELECT c.relname, pg_get_viewdef(c.oid, true) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname=$1 AND c.relkind='v' ORDER BY c.oid`, schema)
	if err != nil {
		return fail("views", err)
	}
	for rows.Next() {
		var name, def string
		if err := rows.Scan(&name, &def); err != nil {
			rows.Close()
			return fail("views", err)
		}
		post = append(post, fmt.Sprintf("CREATE VIEW %s AS %s", qi(name), strings.TrimSuffix(strings.TrimSpace(def), ";")))
		m.Objects["views"]++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fail("views", err)
	}
	return pre, data, post, fks, nil
}

func lit(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Restore loads an artifact into new schemas in one transaction and re-reads every table.
func (p *Provider) Restore(ctx context.Context, c provider.Connection, req provider.RestoreRequest, r io.Reader) (*provider.RestoreResult, error) {
	start := time.Now()
	for src, dst := range req.Schemas {
		if !userSchema(src) || !userSchema(dst) {
			return nil, provider.Permanent("invalid schema mapping "+src+" -> "+dst, nil)
		}
	}
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, classify("begin", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, sessionSettings); err != nil {
		return nil, classify("session settings", err)
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, provider.Permanent("artifact is not a gzip archive", err)
	}
	tr := tar.NewReader(gz)
	metas := map[string]preDDL{}
	var manifest *provider.BackupManifest
	target := func(src string) (string, error) {
		dst, ok := req.Schemas[src]
		if !ok {
			return "", provider.Permanent("no target schema given for "+src, nil)
		}
		return dst, nil
	}
	setPath := func(schema string) error {
		_, err := tx.Exec(ctx, "SET LOCAL search_path = "+qi(schema))
		return err
	}
	execAll := func(schema string, stmts []string) error {
		if err := setPath(schema); err != nil {
			return classify("search_path", err)
		}
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return classify("restore DDL", fmt.Errorf("%w (statement: %.200s)", err, s))
			}
		}
		return nil
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, provider.Permanent("corrupt archive", err)
		}
		name := h.Name
		switch {
		case strings.HasPrefix(name, "ddl/") && strings.HasSuffix(name, ".pre.json"):
			src := strings.TrimSuffix(strings.TrimPrefix(name, "ddl/"), ".pre.json")
			dst, err := target(src)
			if err != nil {
				return nil, err
			}
			var pd preDDL
			if err := json.NewDecoder(io.LimitReader(tr, 64<<20)).Decode(&pd); err != nil {
				return nil, provider.Permanent("corrupt DDL for "+src, err)
			}
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, dst).Scan(&exists); err != nil {
				return nil, classify("schema lookup", err)
			}
			if exists {
				return nil, provider.WithCode(provider.Permanent("target schema "+dst+" already exists; restores never overwrite", nil), provider.CodeConflict)
			}
			if _, err := tx.Exec(ctx, "CREATE SCHEMA "+qi(dst)); err != nil {
				return nil, classify("create schema", err)
			}
			if err := execAll(dst, pd.Statements); err != nil {
				return nil, err
			}
			metas[src] = pd
		case strings.HasPrefix(name, "data/"):
			parts := strings.SplitN(strings.TrimPrefix(name, "data/"), "/", 2)
			if len(parts) != 2 {
				return nil, provider.Permanent("corrupt data entry "+name, nil)
			}
			src, table := parts[0], strings.TrimSuffix(parts[1], ".copy")
			dst, err := target(src)
			if err != nil {
				return nil, err
			}
			var cols []string
			for _, t := range metas[src].Tables {
				if t.Name == table {
					cols = t.Columns
				}
			}
			if cols == nil {
				return nil, provider.Permanent("data for unknown table "+table, nil)
			}
			q := make([]string, len(cols))
			for i, c := range cols {
				q[i] = qi(c)
			}
			if _, err := tx.Conn().PgConn().CopyFrom(ctx, tr, fmt.Sprintf("COPY %s (%s) FROM STDIN", qi(dst, table), strings.Join(q, ", "))); err != nil {
				return nil, classify("load "+table, err)
			}
		case strings.HasPrefix(name, "ddl/") && (strings.HasSuffix(name, ".post.json") || strings.HasSuffix(name, ".fk.json")):
			src := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(name, "ddl/"), ".post.json"), ".fk.json")
			dst, err := target(src)
			if err != nil {
				return nil, err
			}
			var stmts []string
			if err := json.NewDecoder(io.LimitReader(tr, 64<<20)).Decode(&stmts); err != nil {
				return nil, provider.Permanent("corrupt DDL for "+src, err)
			}
			if err := execAll(dst, stmts); err != nil {
				return nil, err
			}
		case name == "manifest.json":
			manifest = &provider.BackupManifest{}
			if err := json.NewDecoder(io.LimitReader(tr, 64<<20)).Decode(manifest); err != nil {
				return nil, provider.Permanent("corrupt manifest", err)
			}
		}
	}
	if manifest == nil {
		return nil, provider.Permanent("archive has no manifest", nil)
	}
	if manifest.FormatVersion > provider.BackupFormatVersion {
		return nil, provider.Permanent(fmt.Sprintf("backup format %d is newer than this worker supports (%d)", manifest.FormatVersion, provider.BackupFormatVersion), nil)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, classify("commit restore", err)
	}
	// Re-read every table canonically, in a fresh snapshot.
	rtx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, classify("begin readback", err)
	}
	defer rtx.Rollback(context.Background())
	if _, err := rtx.Exec(ctx, sessionSettings); err != nil {
		return nil, classify("session settings", err)
	}
	res := &provider.RestoreResult{Tables: []provider.TableManifest{}}
	for _, t := range manifest.Tables {
		dst := req.Schemas[t.Schema]
		h := sha256.New()
		ch := &countingHash{h: h}
		if _, err := rtx.Conn().PgConn().CopyTo(ctx, ch, canonicalCopy(dst, t.Name, t.Columns)); err != nil {
			return nil, classify("read back "+t.Name, err)
		}
		res.Tables = append(res.Tables, provider.TableManifest{Schema: dst, Name: t.Name, Rows: ch.rows, SHA256: hex.EncodeToString(h.Sum(nil)), Columns: t.Columns})
	}
	res.Duration = time.Since(start)
	return res, nil
}

// DropScratch removes a restore-test schema.
func (p *Provider) DropScratch(ctx context.Context, c provider.Connection, schema string) error {
	if !strings.HasPrefix(schema, provider.ScratchPrefix) || !userSchema(schema) {
		return provider.Permanent("refusing to drop non-scratch schema "+schema, nil)
	}
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+qi(schema)+" CASCADE"); err != nil {
		return classify("drop scratch schema", err)
	}
	return nil
}
