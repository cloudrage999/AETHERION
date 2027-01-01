// Package lineage records and queries data lineage (CAP-DAT-012, CAP-MIG-011).
//
// External pipelines (Airflow, Spark, dbt, Flink and others) report lineage as OpenLineage run
// events; AETHERION stores the datasets and job edges they describe, including column lineage.
// AETHERION's own data movements are derived from their records, so they need no events:
// database migrations contribute table and column edges from their current mapping, together
// with encryption in transit measured on both sessions at assessment, and file and object
// transfers contribute edges with the encryption measured at the transfer.
//
// Datasets use OpenLineage naming, so a migration's PostgreSQL tables
// (postgres://host:port, database.schema.table) join the same nodes that an Airflow or dbt
// event names.
package lineage

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/pkg/clip"
)

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service is the lineage service.
type Service struct{}

// Dataset names one dataset in OpenLineage naming.
type Dataset struct {
	Namespace string         `json:"namespace"`
	Name      string         `json:"name"`
	Facets    map[string]any `json:"facets,omitempty"`
}

// RunEvent is the subset of an OpenLineage RunEvent that lineage needs.
type RunEvent struct {
	EventType string    `json:"eventType"`
	EventTime time.Time `json:"eventTime"`
	Run       struct {
		RunID string `json:"runId"`
	} `json:"run"`
	Job struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"job"`
	Inputs   []Dataset `json:"inputs"`
	Outputs  []Dataset `json:"outputs"`
	Producer string    `json:"producer"`
}

// ColumnEdge is one column-level dependency on an edge.
type ColumnEdge struct {
	Input     string `json:"input"`
	Output    string `json:"output"`
	Transform string `json:"transform,omitempty"`
}

// Edge is one job edge from an input dataset to an output dataset.
type Edge struct {
	Source  string       `json:"source"` // openlineage | migration | transfer
	Job     string       `json:"job"`
	JobRef  string       `json:"job_ref,omitempty"`
	From    string       `json:"from"`
	To      string       `json:"to"`
	State   string       `json:"state"`
	At      *time.Time   `json:"at,omitempty"`
	Columns []ColumnEdge `json:"columns,omitempty"`
	// Transport is encryption in transit for AETHERION's own movements: measured, configured or unknown.
	Transport map[string]any `json:"transport,omitempty"`
}

// Graph is the result of a lineage query.
type Graph struct {
	Root      string   `json:"root"`
	Direction string   `json:"direction"`
	Depth     int      `json:"depth"`
	Nodes     []string `json:"nodes"`
	Edges     []Edge   `json:"edges"`
	Truncated bool     `json:"truncated"`
}

func key(ns, name string) string { return ns + "|" + name }

func validName(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsAny(s, "\x00\n\r|")
}

// Ingest stores an OpenLineage event. COMPLETE records edges and datasets; FAIL and ABORT
// mark the job's edges; START, RUNNING and OTHER are recorded only. Redelivery is a no-op.
func (s *Service) Ingest(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, ev RunEvent) (map[string]any, error) {
	ev.EventType = strings.ToUpper(ev.EventType)
	switch ev.EventType {
	case "START", "RUNNING", "COMPLETE", "ABORT", "FAIL", "OTHER":
	default:
		return nil, bad("eventType must be START, RUNNING, COMPLETE, ABORT, FAIL or OTHER")
	}
	if ev.EventTime.IsZero() || ev.EventTime.After(time.Now().Add(time.Hour)) {
		return nil, bad("eventTime is required and may not be in the future")
	}
	if !validName(ev.Run.RunID, 200) || !validName(ev.Job.Namespace, 500) || !validName(ev.Job.Name, 500) {
		return nil, bad("run.runId, job.namespace and job.name are required")
	}
	if len(ev.Inputs) > 500 || len(ev.Outputs) > 500 {
		return nil, bad("at most 500 inputs and 500 outputs")
	}
	for _, d := range append(append([]Dataset{}, ev.Inputs...), ev.Outputs...) {
		if !validName(d.Namespace, 500) || !validName(d.Name, 1000) {
			return nil, bad("every dataset needs a namespace and a name")
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO lineage_events (tenant_id, cell_id, run_id, event_type, event_time, job_ns, job_name, producer, inputs, outputs, received_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (tenant_id, run_id, event_type, event_time) DO NOTHING`,
		tenantID, cellID, ev.Run.RunID, ev.EventType, ev.EventTime, ev.Job.Namespace, ev.Job.Name, truncate(ev.Producer, 500), len(ev.Inputs), len(ev.Outputs), actor)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return map[string]any{"duplicate": true}, nil
	}
	edges := 0
	switch ev.EventType {
	case "COMPLETE":
		for _, d := range append(append([]Dataset{}, ev.Inputs...), ev.Outputs...) {
			if _, err := tx.Exec(ctx, `INSERT INTO lineage_datasets (tenant_id, cell_id, ns, name, fields) VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT (tenant_id, ns, name) DO UPDATE SET last_seen=now(), fields=CASE WHEN EXCLUDED.fields='[]' THEN lineage_datasets.fields ELSE EXCLUDED.fields END`,
				tenantID, cellID, d.Namespace, d.Name, schemaFields(d)); err != nil {
				return nil, err
			}
		}
		for _, out := range ev.Outputs {
			cols := columnLineage(out)
			for _, in := range ev.Inputs {
				var mine []ColumnEdge
				for _, c := range cols[key(in.Namespace, in.Name)] {
					mine = append(mine, c)
				}
				if mine == nil {
					mine = []ColumnEdge{}
				}
				if _, err := tx.Exec(ctx, `INSERT INTO lineage_edges (tenant_id, cell_id, job_ns, job_name, in_ns, in_name, out_ns, out_name, columns, last_run_id, last_state, last_time)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'COMPLETE',$11)
					ON CONFLICT (tenant_id, job_ns, job_name, in_ns, in_name, out_ns, out_name) DO UPDATE SET
					  columns=EXCLUDED.columns, last_run_id=EXCLUDED.last_run_id, last_state='COMPLETE', last_time=EXCLUDED.last_time
					WHERE lineage_edges.last_time <= EXCLUDED.last_time`,
					tenantID, cellID, ev.Job.Namespace, ev.Job.Name, in.Namespace, in.Name, out.Namespace, out.Name, mine, ev.Run.RunID, ev.EventTime); err != nil {
					return nil, err
				}
				edges++
			}
		}
	case "FAIL", "ABORT":
		if _, err := tx.Exec(ctx, `UPDATE lineage_edges SET last_state=$4, last_run_id=$5, last_time=$6
			WHERE tenant_id=$1 AND job_ns=$2 AND job_name=$3 AND last_time <= $6`, tenantID, ev.Job.Namespace, ev.Job.Name, ev.EventType, ev.Run.RunID, ev.EventTime); err != nil {
			return nil, err
		}
	}
	if ev.EventType == "COMPLETE" || ev.EventType == "FAIL" || ev.EventType == "ABORT" {
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "lineage.event",
			Target: ev.Job.Namespace + "/" + ev.Job.Name, Outcome: "success", Payload: map[string]any{"event": ev.EventType, "run_id": ev.Run.RunID, "edges": edges}}); err != nil {
			return nil, err
		}
	}
	return map[string]any{"duplicate": false, "edges": edges}, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return clip.Text(s, n)
	}
	return s
}

// schemaFields reads the schema facet's field names.
func schemaFields(d Dataset) []string {
	out := []string{}
	sf, _ := d.Facets["schema"].(map[string]any)
	fields, _ := sf["fields"].([]any)
	for _, f := range fields {
		if m, ok := f.(map[string]any); ok {
			if n, ok := m["name"].(string); ok && len(out) < 500 {
				out = append(out, n)
			}
		}
	}
	return out
}

// columnLineage reads the columnLineage facet: output field -> input fields, grouped by input dataset.
func columnLineage(d Dataset) map[string][]ColumnEdge {
	out := map[string][]ColumnEdge{}
	cl, _ := d.Facets["columnLineage"].(map[string]any)
	fields, _ := cl["fields"].(map[string]any)
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, outField := range names {
		f, _ := fields[outField].(map[string]any)
		inputs, _ := f["inputFields"].([]any)
		tr, _ := f["transformationDescription"].(string)
		for _, x := range inputs {
			m, _ := x.(map[string]any)
			ns, _ := m["namespace"].(string)
			name, _ := m["name"].(string)
			field, _ := m["field"].(string)
			if ns == "" || name == "" || field == "" {
				continue
			}
			k := key(ns, name)
			if len(out[k]) < 1000 {
				out[k] = append(out[k], ColumnEdge{Input: field, Output: outField, Transform: truncate(tr, 200)})
			}
		}
	}
	return out
}

// connInfo is what lineage needs from a connection.
type connInfo struct {
	name, provider string
	config         map[string]any
}

// Namespace returns a connection's OpenLineage namespace and the dataset name prefix.
func (c connInfo) namespace(id string) (ns, prefix string) {
	str := func(k string) string { v, _ := c.config[k].(string); return v }
	port := func(def string) string {
		switch v := c.config["port"].(type) {
		case float64:
			return fmt.Sprint(int(v))
		case string:
			if v != "" {
				return v
			}
		}
		return def
	}
	switch c.provider {
	case "postgresql", "postgres":
		if h := str("host"); h != "" {
			return "postgres://" + h + ":" + port("5432"), str("database") + "."
		}
	case "mysql":
		if h := str("host"); h != "" {
			return "mysql://" + h + ":" + port("3306"), ""
		}
	}
	return "aetherion:connection/" + id, ""
}

// configuredTransport describes the encryption a connection's settings demand.
func (c connInfo) configuredTransport() string {
	if c.provider != "postgresql" && c.provider != "postgres" {
		return "unknown"
	}
	switch v, _ := c.config["sslmode"].(string); v {
	case "verify-full", "verify-ca":
		return "required and verified"
	case "require":
		return "required, server not verified"
	case "disable":
		return "disabled"
	default:
		return "opportunistic (" + map[bool]string{true: "prefer", false: v}[v == ""] + ")"
	}
}

func loadConns(ctx context.Context, tx pgx.Tx) (map[string]connInfo, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, name, provider, config FROM connections`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]connInfo{}
	for rows.Next() {
		var id string
		var c connInfo
		if err := rows.Scan(&id, &c.name, &c.provider, &c.config); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}

type mapping struct {
	Tables []struct {
		Source  string `json:"source"`
		Target  string `json:"target"`
		Columns []struct {
			Source    string `json:"source"`
			Target    string `json:"target"`
			Transform string `json:"transform"`
		} `json:"columns"`
	} `json:"tables"`
}

// derived returns edges from AETHERION's own migrations and transfers.
func derived(ctx context.Context, tx pgx.Tx) ([]Edge, error) {
	conns, err := loadConns(ctx, tx)
	if err != nil {
		return nil, err
	}
	var out []Edge
	rows, err := tx.Query(ctx, `SELECT m.id::text, m.name, m.status, m.source_connection_id::text, m.target_connection_id::text, m.source_schema, m.target_schema,
		m.assessment->'source'->'transport', m.assessment->'target'->'transport', m.assessed_at, mp.spec
		FROM migrations m JOIN LATERAL (SELECT spec FROM migration_mappings WHERE migration_id=m.id ORDER BY version DESC LIMIT 1) mp ON true`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name, status, src, dst, ss, ts string
		var srcTr, dstTr json.RawMessage
		var at *time.Time
		var spec mapping
		if err := rows.Scan(&id, &name, &status, &src, &dst, &ss, &ts, &srcTr, &dstTr, &at, &spec); err != nil {
			rows.Close()
			return nil, err
		}
		sns, sp := conns[src].namespace(src)
		tns, tp := conns[dst].namespace(dst)
		transport := map[string]any{"source_configured": conns[src].configuredTransport(), "target_configured": conns[dst].configuredTransport()}
		for side, raw := range map[string]json.RawMessage{"source_measured": srcTr, "target_measured": dstTr} {
			var m map[string]any
			if len(raw) > 0 && json.Unmarshal(raw, &m) == nil && m != nil {
				transport[side] = m
			}
		}
		for _, t := range spec.Tables {
			e := Edge{Source: "migration", Job: "aetherion:migration/" + name, JobRef: id, From: key(sns, sp+ss+"."+t.Source), To: key(tns, tp+ts+"."+t.Target),
				State: status, At: at, Transport: transport, Columns: []ColumnEdge{}}
			for _, c := range t.Columns {
				if c.Source != "" {
					e.Columns = append(e.Columns, ColumnEdge{Input: c.Source, Output: c.Target, Transform: c.Transform})
				}
			}
			out = append(out, e)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text, source_connection_id::text, source_path, target_connection_id::text, target_path, status,
		source_encrypted, target_encrypted, COALESCE(completed_at, created_at) FROM transfers WHERE status='succeeded'`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, src, sp, dst, tp, status string
		var se, te *bool
		var at time.Time
		if err := rows.Scan(&id, &src, &sp, &dst, &tp, &status, &se, &te, &at); err != nil {
			rows.Close()
			return nil, err
		}
		sns, _ := conns[src].namespace(src)
		tns, _ := conns[dst].namespace(dst)
		tr := map[string]any{}
		if se != nil {
			tr["source_measured"] = map[string]any{"encrypted": *se}
		}
		if te != nil {
			tr["target_measured"] = map[string]any{"encrypted": *te}
		}
		out = append(out, Edge{Source: "transfer", Job: "aetherion:transfer", JobRef: id, From: key(sns, sp), To: key(tns, tp), State: status, At: &at, Transport: tr})
	}
	rows.Close()
	return out, rows.Err()
}

func stored(ctx context.Context, tx pgx.Tx) ([]Edge, error) {
	rows, err := tx.Query(ctx, `SELECT job_ns, job_name, in_ns, in_name, out_ns, out_name, columns, last_state, last_time FROM lineage_edges`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var jns, jn, ins, in, ons, on, st string
		var cols []ColumnEdge
		var at time.Time
		if err := rows.Scan(&jns, &jn, &ins, &in, &ons, &on, &cols, &st, &at); err != nil {
			return nil, err
		}
		out = append(out, Edge{Source: "openlineage", Job: jns + "/" + jn, From: key(ins, in), To: key(ons, on), State: st, At: &at, Columns: cols})
	}
	return out, rows.Err()
}

// MaxEdges bounds one graph answer.
const MaxEdges = 2000

// Query walks the lineage graph from one dataset, upstream, downstream or both, to depth.
func (s *Service) Query(ctx context.Context, tx pgx.Tx, ns, name, direction string, depth int) (*Graph, error) {
	if !validName(ns, 500) || !validName(name, 1000) {
		return nil, bad("namespace and name are required")
	}
	if direction == "" {
		direction = "both"
	}
	if direction != "upstream" && direction != "downstream" && direction != "both" {
		return nil, bad("direction must be upstream, downstream or both")
	}
	if depth == 0 {
		depth = 3
	}
	if depth < 1 || depth > 10 {
		return nil, bad("depth must be between 1 and 10")
	}
	all, err := stored(ctx, tx)
	if err != nil {
		return nil, err
	}
	d, err := derived(ctx, tx)
	if err != nil {
		return nil, err
	}
	all = append(all, d...)
	byFrom, byTo := map[string][]int{}, map[string][]int{}
	for i, e := range all {
		byFrom[e.From] = append(byFrom[e.From], i)
		byTo[e.To] = append(byTo[e.To], i)
	}
	root := key(ns, name)
	g := &Graph{Root: root, Direction: direction, Depth: depth, Nodes: []string{}, Edges: []Edge{}}
	seenNode, seenEdge := map[string]bool{root: true}, map[int]bool{}
	walk := func(next map[string][]int, other func(Edge) string) {
		frontier := []string{root}
		for level := 0; level < depth && len(frontier) > 0; level++ {
			var nf []string
			for _, n := range frontier {
				for _, i := range next[n] {
					if seenEdge[i] {
						continue
					}
					if len(g.Edges) >= MaxEdges {
						g.Truncated = true
						return
					}
					seenEdge[i] = true
					g.Edges = append(g.Edges, all[i])
					if o := other(all[i]); !seenNode[o] {
						seenNode[o] = true
						nf = append(nf, o)
					}
				}
			}
			frontier = nf
		}
	}
	if direction != "upstream" {
		walk(byFrom, func(e Edge) string { return e.To })
	}
	if direction != "downstream" {
		walk(byTo, func(e Edge) string { return e.From })
	}
	if len(g.Edges) == 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM lineage_datasets WHERE ns=$1 AND name=$2`, ns, name).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, &Error{404, "no lineage is known for this dataset"}
		}
	}
	for n := range seenNode {
		g.Nodes = append(g.Nodes, n)
	}
	sort.Strings(g.Nodes)
	return g, nil
}

// Datasets lists known datasets (from events and derived edges) whose name contains q.
func (s *Service) Datasets(ctx context.Context, tx pgx.Tx, q string) ([]string, error) {
	set := map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT ns, name FROM lineage_datasets`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ns, n string
		if err := rows.Scan(&ns, &n); err != nil {
			rows.Close()
			return nil, err
		}
		set[key(ns, n)] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	d, err := derived(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, e := range d {
		set[e.From], set[e.To] = true, true
	}
	out := []string{}
	for k := range set {
		if q == "" || strings.Contains(strings.ToLower(k), strings.ToLower(q)) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out, nil
}
