package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/provider"
)

var _ provider.DataExplorer = (*Provider)(nil)

const maxSchemaTables = 2000

// DataSchema introspects tables, views, columns, keys and indexes of user schemas.
func (p *Provider) DataSchema(ctx context.Context, c provider.Connection, req provider.SchemaRequest) (*provider.DataSchema, error) {
	conn, pc, err := p.connect(ctx, c, req.Database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, classify("begin", err)
	}
	defer tx.Rollback(ctx)
	db := req.Database
	if db == "" {
		db = pc.database
	}
	out := &provider.DataSchema{Database: db, Schemas: []provider.SchemaInfo{}}
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version')`).Scan(&out.ServerVersion); err != nil {
		return nil, classify("version", err)
	}
	rows, err := tx.Query(ctx, `SELECT c.oid, n.nspname, c.relname, c.relkind::text, greatest(c.reltuples, 0)::bigint,
			CASE WHEN c.relkind IN ('r','m','p') THEN coalesce(pg_total_relation_size(c.oid), 0) ELSE 0 END, coalesce(obj_description(c.oid, 'pg_class'), '')
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE c.relkind IN ('r','v','m','f','p') AND NOT c.relispartition
			AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%'
			AND ($1 = '' OR n.nspname = $1)
		ORDER BY n.nspname, c.relname LIMIT $2`, req.Schema, maxSchemaTables+1)
	if err != nil {
		return nil, classify("tables", err)
	}
	type rel struct {
		oid                uint32
		schema, name, kind string
		rows, size         int64
		comment            string
	}
	var rels []rel
	for rows.Next() {
		var r rel
		if err := rows.Scan(&r.oid, &r.schema, &r.name, &r.kind, &r.rows, &r.size, &r.comment); err != nil {
			rows.Close()
			return nil, classify("tables", err)
		}
		rels = append(rels, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify("tables", err)
	}
	if len(rels) > maxSchemaTables {
		rels, out.Truncated = rels[:maxSchemaTables], true
	}
	kinds := map[string]string{"r": "table", "v": "view", "m": "materialized_view", "f": "foreign_table", "p": "partitioned_table"}
	idx := map[string]int{}
	for _, r := range rels {
		t := provider.TableInfo{Name: r.name, Kind: kinds[r.kind], RowEstimate: r.rows, SizeBytes: r.size, Comment: r.comment,
			PrimaryKey: []string{}, Columns: []provider.ColumnInfo{}, Indexes: []provider.IndexInfo{}, ForeignKeys: []provider.ForeignKey{}}
		crow, err := tx.Query(ctx, `SELECT a.attname, format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, pg_get_expr(d.adbin, d.adrelid)
			FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
			WHERE a.attrelid=$1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`, r.oid)
		if err != nil {
			return nil, classify("columns", err)
		}
		for crow.Next() {
			var col provider.ColumnInfo
			if err := crow.Scan(&col.Name, &col.Type, &col.Nullable, &col.Default); err != nil {
				crow.Close()
				return nil, classify("columns", err)
			}
			t.Columns = append(t.Columns, col)
		}
		crow.Close()
		if err := crow.Err(); err != nil {
			return nil, classify("columns", err)
		}
		irow, err := tx.Query(ctx, `SELECT ic.relname, pg_get_indexdef(i.indexrelid), i.indisunique, i.indisprimary,
				coalesce((SELECT array_agg(a.attname ORDER BY k.ord) FROM unnest(i.indkey) WITH ORDINALITY k(attnum, ord) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum), '{}')
			FROM pg_index i JOIN pg_class ic ON ic.oid=i.indexrelid WHERE i.indrelid=$1 ORDER BY ic.relname`, r.oid)
		if err != nil {
			return nil, classify("indexes", err)
		}
		for irow.Next() {
			var ix provider.IndexInfo
			var primary bool
			var cols []string
			if err := irow.Scan(&ix.Name, &ix.Definition, &ix.Unique, &primary, &cols); err != nil {
				irow.Close()
				return nil, classify("indexes", err)
			}
			if primary {
				t.PrimaryKey = cols
			}
			t.Indexes = append(t.Indexes, ix)
		}
		irow.Close()
		if err := irow.Err(); err != nil {
			return nil, classify("indexes", err)
		}
		frow, err := tx.Query(ctx, `SELECT con.conname, pg_get_constraintdef(con.oid),
				coalesce((SELECT array_agg(a.attname ORDER BY k.ord) FROM unnest(con.conkey) WITH ORDINALITY k(attnum, ord) JOIN pg_attribute a ON a.attrelid=con.conrelid AND a.attnum=k.attnum), '{}')
			FROM pg_constraint con WHERE con.conrelid=$1 AND con.contype='f' ORDER BY con.conname`, r.oid)
		if err != nil {
			return nil, classify("foreign keys", err)
		}
		for frow.Next() {
			var fk provider.ForeignKey
			var def string
			if err := frow.Scan(&fk.Name, &def, &fk.Columns); err != nil {
				frow.Close()
				return nil, classify("foreign keys", err)
			}
			if i := strings.Index(def, "REFERENCES "); i >= 0 {
				fk.References = strings.TrimSpace(def[i+len("REFERENCES "):])
			}
			t.ForeignKeys = append(t.ForeignKeys, fk)
		}
		frow.Close()
		if err := frow.Err(); err != nil {
			return nil, classify("foreign keys", err)
		}
		i, ok := idx[r.schema]
		if !ok {
			out.Schemas = append(out.Schemas, provider.SchemaInfo{Name: r.schema, Tables: []provider.TableInfo{}})
			i = len(out.Schemas) - 1
			idx[r.schema] = i
		}
		out.Schemas[i].Tables = append(out.Schemas[i].Tables, t)
	}
	return out, nil
}

// DataQuery runs one statement. Reads run in a READ ONLY transaction that is rolled back;
// writes run in a transaction that commits only if the statement succeeds. Values come back
// as PostgreSQL's text rendering; masked source columns are replaced before leaving.
func (p *Provider) DataQuery(ctx context.Context, c provider.Connection, req provider.QueryRequest) (*provider.QueryResult, error) {
	if strings.TrimSpace(req.SQL) == "" {
		return nil, provider.WithCode(provider.Permanent("empty statement", nil), provider.CodeInvalid)
	}
	if req.MaxRows <= 0 || req.MaxRows > 10000 {
		req.MaxRows = 1000
	}
	if req.TimeoutSeconds <= 0 || req.TimeoutSeconds > 300 {
		req.TimeoutSeconds = 30
	}
	conn, _, err := p.connect(ctx, c, req.Database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	mode := pgx.ReadOnly
	if req.Write {
		mode = pgx.ReadWrite
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: mode})
	if err != nil {
		return nil, classify("begin", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = '%ds'; SET LOCAL lock_timeout = '5s'; SET LOCAL idle_in_transaction_session_timeout = '60s'", req.TimeoutSeconds)); err != nil {
		return nil, classify("session settings", err)
	}
	res := &provider.QueryResult{Columns: []provider.QueryColumn{}, Rows: [][]*string{}}
	if req.Explain {
		opts := "FORMAT JSON"
		if req.Analyze && !req.Write {
			opts = "ANALYZE, BUFFERS, FORMAT JSON"
		}
		var plan []byte
		start := time.Now()
		if err := tx.QueryRow(ctx, "EXPLAIN ("+opts+") "+req.SQL, pgx.QueryExecModeExec).Scan(&plan); err != nil {
			return nil, classify("explain", err)
		}
		res.DurationMS = float64(time.Since(start).Microseconds()) / 1000
		res.Plan, res.CommandTag = json.RawMessage(plan), "EXPLAIN"
		return res, nil
	}
	scope, err := readMaskScope(ctx, tx, req)
	if err != nil {
		return nil, classify("masking", err)
	}
	start := time.Now()
	rows, err := tx.Query(ctx, req.SQL, pgx.QueryExecModeExec) // extended protocol: exactly one statement per call
	if err != nil {
		return nil, classify("query", scope.hide(err))
	}
	fds := append([]pgconn.FieldDescription{}, rows.FieldDescriptions()...) // the driver reuses this buffer on the next query
	var raws [][][]byte
	for rows.Next() {
		res.RowCount++
		if len(raws) >= req.MaxRows {
			res.Truncated = true
			continue
		}
		raw := rows.RawValues()
		cp := make([][]byte, len(raw))
		for i, v := range raw {
			if v != nil {
				cp[i] = append([]byte{}, v...)
			}
		}
		raws = append(raws, cp)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, classify("query", scope.hide(err))
	}
	// The connection is free again: resolve where each column comes from, then mask.
	masked := make([]bool, len(fds))
	sources, err := sourceNames(ctx, conn, fds)
	if err != nil { // without the sources nothing says what to mask
		return nil, classify("result columns", err)
	}
	for i, fd := range fds {
		typ := fmt.Sprint(fd.DataTypeOID)
		if t, ok := conn.TypeMap().TypeForOID(fd.DataTypeOID); ok {
			typ = t.Name
		}
		col := provider.QueryColumn{Name: fd.Name, Type: typ, Source: sources[i]}
		attr := sources[i][strings.LastIndex(sources[i], ".")+1:]
		if scope.masks(i, fd.TableOID, attr) {
			col.Masked, masked[i] = true, true
		}
		res.Columns = append(res.Columns, col)
	}
	for _, raw := range raws {
		row := make([]*string, len(raw))
		for i, v := range raw {
			if v == nil {
				continue
			}
			s := string(v)
			if masked[i] {
				s = mask(s)
			}
			row[i] = &s
		}
		res.Rows = append(res.Rows, row)
	}
	tag := rows.CommandTag()
	res.CommandTag = tag.String()
	if len(fds) == 0 {
		res.RowCount = tag.RowsAffected()
	}
	if req.Write {
		if err := tx.Commit(ctx); err != nil {
			return nil, classify("commit", err)
		}
	}
	res.DurationMS = float64(time.Since(start).Microseconds()) / 1000
	return res, nil
}

// mask keeps the shape of a value (length class and the last two characters of long ones)
// so people can tell rows apart without seeing the data.
func mask(s string) string {
	r := []rune(s)
	if len(r) <= 4 {
		return "••••"
	}
	return "••••" + string(r[len(r)-2:])
}

// sourceNames resolves result columns that come straight from a table column.
func sourceNames(ctx context.Context, conn *pgx.Conn, fds []pgconn.FieldDescription) ([]string, error) {
	out := make([]string, len(fds))
	var oids []uint32
	var nums []int16
	for _, fd := range fds {
		if fd.TableOID != 0 && fd.TableAttributeNumber > 0 {
			oids = append(oids, fd.TableOID)
			nums = append(nums, int16(fd.TableAttributeNumber))
		}
	}
	if len(oids) == 0 {
		return out, nil
	}
	rows, err := conn.Query(ctx, `SELECT x.oid, x.num, n.nspname || '.' || c.relname || '.' || a.attname FROM unnest($1::oid[], $2::int2[]) AS x(oid, num)
		JOIN pg_class c ON c.oid=x.oid JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=x.oid AND a.attnum=x.num`, oids, nums)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[[2]int64]string{}
	for rows.Next() {
		var oid uint32
		var num int16
		var name string
		if err := rows.Scan(&oid, &num, &name); err != nil {
			return nil, err
		}
		names[[2]int64{int64(oid), int64(num)}] = name
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, fd := range fds {
		out[i] = names[[2]int64{int64(fd.TableOID), int64(fd.TableAttributeNumber)}]
	}
	return out, nil
}

// DataHealth reports replication, slots, connections, sizes and long-running sessions.
func (p *Provider) DataHealth(ctx context.Context, c provider.Connection, database string) (*provider.DataHealth, error) {
	conn, _, err := p.connect(ctx, c, database)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	h := &provider.DataHealth{Replicas: []provider.Replica{}, Slots: []provider.ReplSlot{}, Databases: []provider.DBSize{}, LongRunning: []provider.LongRunning{}, Findings: []string{}}
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'), pg_is_in_recovery(), (SELECT count(*) FROM pg_stat_activity), current_setting('max_connections')::int,
			CASE WHEN pg_is_in_recovery() THEN extract(epoch FROM now() - pg_last_xact_replay_timestamp())::float8 END`).Scan(&h.ServerVersion, &h.InRecovery, &h.Connections, &h.MaxConnections, &h.ReceiverLagSec); err != nil {
		return nil, classify("health", err)
	}
	rows, err := conn.Query(ctx, `SELECT coalesce(application_name,''), coalesce(client_addr::text,''), coalesce(state,''), coalesce(sync_state,''),
			coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0)::bigint, extract(epoch FROM replay_lag)::float8 FROM pg_stat_replication`)
	if err == nil {
		for rows.Next() {
			var r provider.Replica
			if rows.Scan(&r.Application, &r.ClientAddr, &r.State, &r.SyncState, &r.LagBytes, &r.ReplayLag) == nil {
				h.Replicas = append(h.Replicas, r)
			}
		}
		rows.Close()
		err = rows.Err()
	}
	if err != nil {
		h.Findings = append(h.Findings, "replication status unavailable to this role")
	}
	rows, err = conn.Query(ctx, `SELECT slot_name, slot_type, active, coalesce(pg_wal_lsn_diff(CASE WHEN pg_is_in_recovery() THEN pg_last_wal_receive_lsn() ELSE pg_current_wal_lsn() END, restart_lsn), 0)::bigint FROM pg_replication_slots`)
	if err == nil {
		for rows.Next() {
			var s provider.ReplSlot
			if rows.Scan(&s.Name, &s.Type, &s.Active, &s.RetainedBytes) == nil {
				h.Slots = append(h.Slots, s)
				if !s.Active {
					h.Findings = append(h.Findings, fmt.Sprintf("replication slot %s is inactive and retains %d bytes of WAL", s.Name, s.RetainedBytes))
				}
			}
		}
		rows.Close()
		err = rows.Err()
	}
	if err != nil {
		h.Findings = append(h.Findings, "replication slots could not be read")
	}
	rows, err = conn.Query(ctx, `SELECT datname, coalesce(pg_database_size(oid), 0) FROM pg_database WHERE datallowconn AND has_database_privilege(datname, 'CONNECT') ORDER BY 2 DESC LIMIT 50`)
	if err == nil {
		for rows.Next() {
			var d provider.DBSize
			if rows.Scan(&d.Name, &d.SizeBytes) == nil {
				h.Databases = append(h.Databases, d)
			}
		}
		rows.Close()
		err = rows.Err()
	}
	if err != nil {
		h.Findings = append(h.Findings, "database sizes could not be read")
	}
	rows, err = conn.Query(ctx, `SELECT pid, coalesce(usename,''), coalesce(application_name,''), coalesce(state,''), extract(epoch FROM now() - query_start)::float8, coalesce(wait_event_type,'')
		FROM pg_stat_activity WHERE state <> 'idle' AND pid <> pg_backend_pid() AND query_start < now() - interval '1 minute' ORDER BY query_start LIMIT 20`)
	if err == nil {
		for rows.Next() {
			var l provider.LongRunning
			if rows.Scan(&l.PID, &l.User, &l.App, &l.State, &l.Seconds, &l.WaitType) == nil {
				h.LongRunning = append(h.LongRunning, l)
			}
		}
		rows.Close()
		err = rows.Err()
	}
	if err != nil {
		h.Findings = append(h.Findings, "running statements could not be read")
	}
	if h.MaxConnections > 0 && h.Connections*100/h.MaxConnections >= 80 {
		h.Findings = append(h.Findings, fmt.Sprintf("%d of %d connections in use", h.Connections, h.MaxConnections))
	}
	if h.ReceiverLagSec != nil && *h.ReceiverLagSec > 60 {
		h.Findings = append(h.Findings, fmt.Sprintf("standby is %.0f seconds behind its primary", *h.ReceiverLagSec))
	}
	for _, r := range h.Replicas {
		if r.ReplayLag != nil && *r.ReplayLag > 60 {
			h.Findings = append(h.Findings, fmt.Sprintf("replica %s is %.0f seconds behind", r.Application, *r.ReplayLag))
		}
	}
	return h, nil
}
