package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/pkg/provider"
)

// maskScope decides which result columns of one statement may carry masked values. Comparing
// a result column's source with the masked columns is not enough: a view or materialized view
// over the table has columns of its own, and so do partitions. The scope follows both, using
// PostgreSQL's dependency records and the plan of the very statement that will run. Whatever
// it cannot trace to an unmasked table column is masked.
type maskScope struct {
	columns map[uint32]map[string]bool // relation (with its partitions and parents) -> masked columns
	views   map[uint32]bool            // views and materialized views that read one of those relations
	plan    []planRel
	output  []string // expressions the top plan node returns, in result order
	merged  bool     // rows of several inputs are mixed, so output names only the first
	touched bool     // the statement reads a masked relation, or that cannot be ruled out
}

type planRel struct {
	oid   uint32
	alias string
}

var (
	// Functions that run SQL given as text, which no plan shows, and the planner's samples.
	opaqueRe = regexp.MustCompile(`(?i)(query|cursor|table|schema|database)_to_xml|ts_stat|dblink|pg_read_|pg_ls_|lo_get|loread|pg_statistic|pg_stats`)
	wordRe   = regexp.MustCompile(`[\p{L}_][\p{L}\p{N}_$]*`)
	outRe    = regexp.MustCompile(`^([a-z_][a-z0-9_$]*)\.([a-z_][a-z0-9_$]*)$`)
	utilRe   = regexp.MustCompile(`(?i)^\s*(show|explain)\b`)
)

// readMaskScope returns nil when nothing is masked.
func readMaskScope(ctx context.Context, tx pgx.Tx, req provider.QueryRequest) (*maskScope, error) {
	if len(req.Mask) == 0 {
		return nil, nil
	}
	s := &maskScope{columns: map[uint32]map[string]bool{}, views: map[uint32]bool{}, touched: req.MaskComputed}
	var schemas, tables, cols []string
	for _, m := range req.Mask {
		schemas, tables, cols = append(schemas, m.Schema), append(tables, m.Table), append(cols, m.Column)
	}
	rows, err := tx.Query(ctx, `WITH RECURSIVE k AS (
			SELECT c.oid, x.col FROM unnest($1::text[], $2::text[], $3::text[]) AS x(s, t, col)
				JOIN pg_namespace n ON n.nspname=x.s JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=x.t
			UNION
			SELECT CASE WHEN i.inhparent=k.oid THEN i.inhrelid ELSE i.inhparent END, k.col
				FROM k JOIN pg_inherits i ON i.inhparent=k.oid OR i.inhrelid=k.oid)
		SELECT oid, col FROM k`, schemas, tables, cols)
	if err != nil {
		return nil, err
	}
	var oids []uint32
	var oid uint32
	var col string
	if _, err := pgx.ForEachRow(rows, []any{&oid, &col}, func() error {
		if s.columns[oid] == nil {
			s.columns[oid] = map[string]bool{}
			oids = append(oids, oid)
		}
		s.columns[oid][col] = true
		return nil
	}); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `WITH RECURSIVE v AS (
			SELECT unnest($1::oid[]) AS oid
			UNION
			SELECT r.ev_class FROM v JOIN pg_depend d ON d.refclassid='pg_class'::regclass AND d.refobjid=v.oid AND d.classid='pg_rewrite'::regclass
				JOIN pg_rewrite r ON r.oid=d.objid WHERE r.ev_class<>v.oid)
		SELECT v.oid FROM v JOIN pg_class c ON c.oid=v.oid WHERE c.relkind IN ('v','m')`, oids)
	if err != nil {
		return nil, err
	}
	if _, err := pgx.ForEachRow(rows, []any{&oid}, func() error { s.views[oid] = true; return nil }); err != nil {
		return nil, err
	}
	if utilRe.MatchString(req.SQL) {
		return s, nil
	}
	if opaqueRe.MatchString(req.SQL) {
		s.touched = true
	}
	words := wordRe.FindAllString(req.SQL, -1)
	for _, w := range words {
		words = append(words, strings.ToLower(w))
	}
	var custom bool // functions written in SQL or a procedural language can read anything
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang
		WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND l.lanname NOT IN ('c','internal') AND p.proname=ANY($1))`, words).Scan(&custom); err != nil {
		return nil, err
	}
	s.touched = s.touched || custom
	if !s.readPlan(ctx, tx, req.SQL) {
		s.touched, s.plan, s.output = true, nil, nil
	}
	return s, nil
}

// readPlan reports whether the statement could be planned.
func (s *maskScope) readPlan(ctx context.Context, tx pgx.Tx, sql string) bool {
	sp, err := tx.Begin(ctx) // a savepoint: a statement that cannot be explained must still run
	if err != nil {
		return false
	}
	defer sp.Rollback(ctx)
	var raw []byte
	if err := sp.QueryRow(ctx, "EXPLAIN (VERBOSE, COSTS OFF, FORMAT JSON) "+sql, pgx.QueryExecModeExec).Scan(&raw); err != nil {
		return false
	}
	var doc []struct{ Plan planNode }
	if json.Unmarshal(raw, &doc) != nil || len(doc) != 1 {
		return false
	}
	s.output = doc[0].Plan.Output
	ok := true
	var walk func(n planNode)
	walk = func(n planNode) {
		switch n.Type {
		case "Append", "Merge Append", "SetOp", "Recursive Union":
			s.merged = true
		}
		if n.Relation != "" {
			var oid uint32
			if err := sp.QueryRow(ctx, `SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2`, n.Schema, n.Relation).Scan(&oid); err != nil {
				ok = false
				return
			}
			s.plan = append(s.plan, planRel{oid, n.Alias})
			s.touched = s.touched || s.columns[oid] != nil || s.views[oid] || (n.Schema == "pg_catalog" && strings.HasPrefix(n.Relation, "pg_statistic"))
		}
		for _, c := range n.Plans {
			walk(c)
		}
	}
	walk(doc[0].Plan)
	return ok
}

type planNode struct {
	Type     string     `json:"Node Type"`
	Relation string     `json:"Relation Name"`
	Schema   string     `json:"Schema"`
	Alias    string     `json:"Alias"`
	Output   []string   `json:"Output"`
	Plans    []planNode `json:"Plans"`
}

// masks reports whether result column i, which comes from attribute name of relation oid (0
// for an expression), must be masked.
func (s *maskScope) masks(i int, oid uint32, name string) bool {
	switch {
	case s == nil:
		return false
	case oid == 0 || name == "":
		return s.touched
	case s.columns[oid][name]:
		return true
	case !s.views[oid] && !s.opaque(name):
		return false
	}
	// A column of a view over a masked table: shown only when the plan traces it to one table
	// column that is not masked.
	if s.merged || i >= len(s.output) {
		return true
	}
	m := outRe.FindStringSubmatch(s.output[i])
	if m == nil {
		return true
	}
	for _, r := range s.plan {
		if r.alias == m[1] {
			return s.columns[r.oid][m[2]] || s.views[r.oid]
		}
	}
	return true
}

// opaque names the columns of pg_stats and pg_statistic that hold sampled values.
func (s *maskScope) opaque(name string) bool {
	return s.touched && (strings.HasPrefix(name, "most_common_") || strings.HasPrefix(name, "stavalues") || name == "histogram_bounds")
}

// hide removes the text of an error that can quote a value, such as a failed cast.
func (s *maskScope) hide(err error) error {
	var pg *pgconn.PgError
	if s == nil || !s.touched || !errors.As(err, &pg) || len(pg.Code) != 5 {
		return err
	}
	if c := pg.Code[:2]; c == "22" || c == "23" || c == "P0" || c == "XX" {
		return &pgconn.PgError{Severity: pg.Severity, Code: pg.Code, Message: "the statement failed on a value; the message is hidden because it can quote masked data"}
	}
	return err
}
