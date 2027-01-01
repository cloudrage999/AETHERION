package dataexp

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// ---- Data classification (CAP-DAT-016) ----

// Classification marks a column as holding a class of sensitive data. Class "none" is a manual
// override that clears an automatic classification.
type Classification struct {
	Schema    string    `json:"schema"`
	Table     string    `json:"table"`
	Column    string    `json:"column"`
	Class     string    `json:"class"`
	Source    string    `json:"source"` // auto | manual
	SetBy     string    `json:"set_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Classes are the supported classes.
var Classes = []string{"email", "phone", "government_id", "financial", "credential", "address", "person_name", "date_of_birth", "network", "health", "free_text_pii", "none"}

var autoRules = []struct {
	re    *regexp.Regexp
	class string
}{
	{regexp.MustCompile(`(^|_)(e?mail|email_address)($|_)`), "email"},
	{regexp.MustCompile(`(^|_)(phone|mobile|msisdn|fax|tel)($|_)`), "phone"},
	{regexp.MustCompile(`(^|_)(ssn|social_security|national_id|passport|tax_id|tin|nino|driver_license|drivers_license)($|_)`), "government_id"},
	{regexp.MustCompile(`(^|_)(card_number|cc_number|credit_card|pan|iban|account_number|routing_number|cvv|bic)($|_)`), "financial"},
	{regexp.MustCompile(`(^|_)(password|passwd|pwd|password_hash|secret|token|api_key|apikey|private_key|otp_secret)($|_)`), "credential"},
	{regexp.MustCompile(`(^|_)(ip|ip_address|ip_addr|mac_address)($|_)`), "network"},
	{regexp.MustCompile(`(^|_)(address|street|address_line\d?|postcode|postal_code|zip|zipcode)($|_)`), "address"},
	{regexp.MustCompile(`(^|_)(first_name|last_name|full_name|surname|given_name|family_name|middle_name)($|_)`), "person_name"},
	{regexp.MustCompile(`(^|_)(dob|date_of_birth|birth_date|birthdate|birthday)($|_)`), "date_of_birth"},
	{regexp.MustCompile(`(^|_)(diagnosis|medical|health_record|blood_type|allergies)($|_)`), "health"},
}

// AutoClass proposes a class for a column name, or "".
func AutoClass(column string) string {
	c := strings.ToLower(column)
	for _, r := range autoRules {
		if r.re.MatchString(c) {
			return r.class
		}
	}
	return ""
}

// Classifications lists a profile's classifications.
func (s *Service) Classifications(ctx context.Context, tx pgx.Tx, profileID string) ([]Classification, error) {
	rows, err := tx.Query(ctx, `SELECT schema_name, table_name, column_name, class, source, set_by, updated_at FROM dx_classifications
		WHERE profile_id=$1 ORDER BY schema_name, table_name, column_name`, profileID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Classification, error) {
		var c Classification
		return c, r.Scan(&c.Schema, &c.Table, &c.Column, &c.Class, &c.Source, &c.SetBy, &c.UpdatedAt)
	})
}

// SetClassification sets a manual classification; manual entries win over automatic ones.
func (s *Service) SetClassification(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, profileID string, in Classification) (*Classification, error) {
	if _, err := s.Profile(ctx, tx, profileID); err != nil {
		return nil, err
	}
	if in.Schema == "" || in.Table == "" || in.Column == "" {
		return nil, bad("schema, table and column are required")
	}
	if !slices.Contains(Classes, in.Class) {
		return nil, bad("class must be one of %s", strings.Join(Classes, ", "))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dx_classifications (id, tenant_id, cell_id, profile_id, schema_name, table_name, column_name, class, source, set_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'manual',$9)
		ON CONFLICT (profile_id, schema_name, table_name, column_name) DO UPDATE SET class=EXCLUDED.class, source='manual', set_by=EXCLUDED.set_by, updated_at=now()`,
		ids.New(), tenantID, cellID, profileID, in.Schema, in.Table, in.Column, in.Class, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.classification.set", "data_profile:"+profileID, "success",
		map[string]any{"column": in.Schema + "." + in.Table + "." + in.Column, "class": in.Class}); err != nil {
		return nil, err
	}
	in.Source, in.SetBy, in.UpdatedAt = "manual", actor, time.Now().UTC()
	return &in, nil
}

func (s *Service) autoClassify(ctx context.Context, tx pgx.Tx, tenantID, cellID, profileID string, sc *provider.DataSchema) (int, error) {
	n := 0
	for _, sch := range sc.Schemas {
		for _, t := range sch.Tables {
			for _, c := range t.Columns {
				class := AutoClass(c.Name)
				if class == "" {
					continue
				}
				tag, err := tx.Exec(ctx, `INSERT INTO dx_classifications (id, tenant_id, cell_id, profile_id, schema_name, table_name, column_name, class, source, set_by)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'auto','system:classifier') ON CONFLICT DO NOTHING`,
					ids.New(), tenantID, cellID, profileID, sch.Name, t.Name, c.Name, class)
				if err != nil {
					return n, err
				}
				n += int(tag.RowsAffected())
			}
		}
	}
	return n, nil
}

// maskPlan is the set of columns to mask for a statement, from the profile's classifications.
func (s *Service) maskPlan(ctx context.Context, tx pgx.Tx, profileID string, v *Verdict) ([]string, bool, error) {
	cls, err := s.Classifications(ctx, tx, profileID)
	if err != nil {
		return nil, false, err
	}
	var cols []string
	computed := false
	for _, c := range cls {
		if c.Class == "none" {
			continue
		}
		cols = append(cols, c.Schema+"."+c.Table+"."+c.Column)
		if v.References(c.Table) {
			computed = true
		}
	}
	return cols, computed, nil
}

// ---- Queries (CAP-DAT-003, CAP-DAT-004, CAP-DAT-017) ----

// Query is one statement and its outcome.
type Query struct {
	ID           string          `json:"id"`
	ProfileID    string          `json:"profile_id"`
	Profile      string          `json:"profile"`
	SQL          string          `json:"sql"`
	SQLSHA256    string          `json:"sql_sha256"`
	Kind         string          `json:"kind"`
	Statement    string          `json:"statement"`
	Destructive  bool            `json:"destructive"`
	Warnings     []string        `json:"warnings"`
	Explain      bool            `json:"explain"`
	Analyze      bool            `json:"analyze"`
	Source       string          `json:"source"`
	Status       string          `json:"status"`
	Reason       string          `json:"reason"`
	RequestedBy  string          `json:"requested_by"`
	ApprovedBy   *string         `json:"approved_by,omitempty"`
	DecidedAt    *time.Time      `json:"decided_at,omitempty"`
	DecisionNote string          `json:"decision_note"`
	Masked       []string        `json:"masked_columns"`
	MaskComputed bool            `json:"mask_computed"`
	Unmasked     bool            `json:"unmasked"`
	Result       json.RawMessage `json:"result,omitempty"`
	Withheld     bool            `json:"result_withheld,omitempty"`
	RowCount     *int64          `json:"row_count,omitempty"`
	DurationMS   *float64        `json:"duration_ms,omitempty"`
	Error        *string         `json:"error,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
}

// QueryInput submits a statement.
type QueryInput struct {
	SQL                string `json:"sql"`
	Explain            bool   `json:"explain"`
	Analyze            bool   `json:"analyze"`
	MaxRows            int    `json:"max_rows"`
	Reason             string `json:"reason"`
	ConfirmDestructive bool   `json:"confirm_destructive"`
}

// Perms is what the caller may do, decided by the delivery layer.
type Perms struct {
	Write  bool // data:write — may submit writes and DDL
	Unmask bool // data:unmask — sees sensitive columns in clear
}

const querySelect = `SELECT q.id::text, q.profile_id::text, p.name, q.sql, q.sql_sha256, q.kind, q.statement, q.destructive, q.warnings, q.do_explain, q.do_analyze,
	q.source, q.status, q.reason, q.requested_by, q.approved_by, q.decided_at, q.decision_note, q.masked, q.mask_computed, q.unmasked, q.result,
	q.row_count, q.duration_ms, q.error, q.created_at, q.finished_at FROM dx_queries q JOIN dx_profiles p ON p.id=q.profile_id`

func scanQuery(r pgx.Row) (*Query, error) {
	var q Query
	err := r.Scan(&q.ID, &q.ProfileID, &q.Profile, &q.SQL, &q.SQLSHA256, &q.Kind, &q.Statement, &q.Destructive, &q.Warnings, &q.Explain, &q.Analyze,
		&q.Source, &q.Status, &q.Reason, &q.RequestedBy, &q.ApprovedBy, &q.DecidedAt, &q.DecisionNote, &q.Masked, &q.MaskComputed, &q.Unmasked, &q.Result,
		&q.RowCount, &q.DurationMS, &q.Error, &q.CreatedAt, &q.FinishedAt)
	return &q, err
}

// view hides results that were produced unmasked from callers who may not unmask.
func view(q *Query, canUnmask bool) *Query {
	if q.Unmasked && !canUnmask && q.Result != nil {
		q.Result, q.Withheld = nil, true
	}
	return q
}

// Submit classifies a statement and either queues it (reads, explains) or holds it for approval
// (writes and DDL). Destructive statements must be confirmed explicitly.
func (s *Service) Submit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, corrID string, perms Perms, profileID, source string, in QueryInput) (*Query, error) {
	p, err := s.Profile(ctx, tx, profileID)
	if err != nil {
		return nil, err
	}
	if len(in.SQL) > 200<<10 {
		return nil, bad("statement exceeds 200KiB")
	}
	v, err := Classify(in.SQL)
	if err != nil {
		return nil, err
	}
	if in.Analyze && !in.Explain {
		return nil, bad("analyze needs explain")
	}
	if in.Explain && in.Analyze && v.Kind != "read" {
		return nil, bad("EXPLAIN ANALYZE executes the statement and is only available for reads; use explain without analyze")
	}
	executes := v.Kind != "read" && !in.Explain // a plain EXPLAIN never executes the statement
	warnings := append([]string{}, v.Warnings...)
	if p.Tier == "production" {
		warnings = append(warnings, "target connection is production")
	}
	status := "queued"
	if executes {
		if !perms.Write {
			return nil, forbidden("writes need the data:write permission")
		}
		if !p.AllowWrite {
			return nil, forbidden("profile %s is read-only; enable allow_write to submit writes", p.Name)
		}
		if v.Destructive && !in.ConfirmDestructive {
			return nil, &Error{428, "destructive statement: " + strings.Join(v.Warnings, "; ") + ". Resubmit with confirm_destructive=true"}
		}
		if strings.TrimSpace(in.Reason) == "" {
			return nil, bad("writes need a reason")
		}
		status = "pending_approval"
	}
	masked, computed, err := s.maskPlan(ctx, tx, p.ID, v)
	if err != nil {
		return nil, err
	}
	unmasked := false
	if perms.Unmask && len(masked) > 0 {
		masked, computed, unmasked = nil, false, true
	}
	if masked == nil {
		masked = []string{}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO dx_queries (id, tenant_id, cell_id, profile_id, sql, sql_sha256, kind, statement, destructive, warnings, do_explain, do_analyze,
		source, status, reason, requested_by, masked, mask_computed, unmasked) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		id, tenantID, cellID, p.ID, in.SQL, sha(in.SQL), v.Kind, v.Statement, v.Destructive, warnings, in.Explain, in.Analyze, source, status, in.Reason,
		actor, masked, computed, unmasked); err != nil {
		return nil, err
	}
	payload := map[string]any{"query_id": id, "kind": v.Kind, "statement": v.Statement, "destructive": v.Destructive, "explain": in.Explain,
		"sql_sha256": sha(in.SQL), "masked_columns": len(masked), "unmasked": unmasked, "source": source}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.query.submitted", "data_profile:"+p.ID, "success", payload); err != nil {
		return nil, err
	}
	if status == "queued" {
		maxRows := in.MaxRows
		if maxRows <= 0 || maxRows > p.MaxRows {
			maxRows = p.MaxRows
		}
		if err := s.enqueue(ctx, tx, tenantID, cellID, actor, corrID, p, id, in.SQL, false, in.Explain, in.Analyze, maxRows, masked, computed); err != nil {
			return nil, err
		}
	}
	return s.Query(ctx, tx, id, true)
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, corrID string, p *Profile, id, sql string, write, explain, analyze bool, maxRows int, masked []string, computed bool) error {
	var mask []provider.MaskColumn
	for _, m := range masked {
		parts := strings.SplitN(m, ".", 3)
		if len(parts) == 3 {
			mask = append(mask, provider.MaskColumn{Schema: parts[0], Table: parts[1], Column: parts[2]})
		}
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "data.query", "data_query:"+id, corrID, actor)
	if err != nil {
		return err
	}
	attempts := 2
	if write {
		attempts = 1 // never re-run a write
	}
	jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobs.KindDataQuery,
		Key: "data:" + id, MaxAttempts: attempts, Input: jobs.DataInput{QueryID: id, Connection: p.ref(), Query: &provider.QueryRequest{
			Database: p.Database, SQL: sql, Write: write, MaxRows: maxRows, TimeoutSeconds: p.TimeoutSeconds, Explain: explain, Analyze: analyze,
			Mask: mask, MaskComputed: computed}}})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE dx_queries SET status='queued', job_id=$2 WHERE id=$1`, id, jobID)
	return err
}

// Query loads one query; canUnmask decides whether unmasked results are shown.
func (s *Service) Query(ctx context.Context, tx pgx.Tx, id string, canUnmask bool) (*Query, error) {
	if !ids.Valid(id) {
		return nil, notFound("query")
	}
	q, err := scanQuery(tx.QueryRow(ctx, querySelect+` WHERE q.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("query")
	}
	if err != nil {
		return nil, err
	}
	return view(q, canUnmask), nil
}

// QueryFilter filters query history.
type QueryFilter struct {
	Before                                     string // id of the last entry of the previous page
	ProfileID, Status, Kind, Text, RequestedBy string
	Limit                                      int
}

// Queries is the query history, newest first, without result rows.
func (s *Service) Queries(ctx context.Context, tx pgx.Tx, f QueryFilter) ([]Query, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := tx.Query(ctx, querySelect+` WHERE ($1='' OR q.profile_id::text=$1) AND ($2='' OR q.status=$2) AND ($3='' OR q.kind=$3)
		AND ($4='' OR q.sql ILIKE '%'||$4||'%') AND ($5='' OR q.requested_by=$5) AND ($7='' OR (q.created_at,q.id) < (SELECT created_at,id FROM dx_queries WHERE id=nullif($7,'')::uuid)) ORDER BY q.created_at DESC, q.id DESC LIMIT $6`,
		f.ProfileID, f.Status, f.Kind, f.Text, f.RequestedBy, f.Limit, f.Before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Query
	for rows.Next() {
		q, err := scanQuery(rows)
		if err != nil {
			return nil, err
		}
		if len(q.Result) > 0 {
			var r provider.QueryResult
			if json.Unmarshal(q.Result, &r) == nil {
				q.RowCount = &r.RowCount
			}
		}
		q.Result = nil
		out = append(out, *q)
	}
	return out, rows.Err()
}

// Approve approves a pending write; the approver must not be the requester.
func (s *Service) Approve(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, corrID, id, note string) (*Query, error) {
	q, err := s.Query(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if q.Status != "pending_approval" {
		return nil, conflict("query is %s, not pending approval", q.Status)
	}
	if q.RequestedBy == actor {
		return nil, forbidden("a write must be approved by someone other than its requester")
	}
	p, err := s.Profile(ctx, tx, q.ProfileID)
	if err != nil {
		return nil, err
	}
	if !p.AllowWrite {
		return nil, forbidden("profile %s is read-only now", p.Name)
	}
	if _, err := tx.Exec(ctx, `UPDATE dx_queries SET approved_by=$2, decided_at=now(), decision_note=$3 WHERE id=$1`, id, actor, note); err != nil {
		return nil, err
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, actor, corrID, p, id, q.SQL, true, false, false, p.MaxRows, q.Masked, q.MaskComputed); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.query.approved", "data_query:"+id, "success",
		map[string]any{"requested_by": q.RequestedBy, "destructive": q.Destructive, "statement": q.Statement, "sql_sha256": q.SQLSHA256}); err != nil {
		return nil, err
	}
	return s.Query(ctx, tx, id, true)
}

// Reject rejects a pending write.
func (s *Service) Reject(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, note string) (*Query, error) {
	return s.decide(ctx, tx, tenantID, cellID, actor, id, note, "rejected")
}

// Cancel withdraws a pending write (requester or approver).
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Query, error) {
	return s.decide(ctx, tx, tenantID, cellID, actor, id, "", "cancelled")
}

func (s *Service) decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, note, status string) (*Query, error) {
	q, err := s.Query(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if q.Status != "pending_approval" {
		return nil, conflict("query is %s, not pending approval", q.Status)
	}
	if status == "rejected" && q.RequestedBy == actor {
		return nil, forbidden("cancel your own request instead of rejecting it")
	}
	if _, err := tx.Exec(ctx, `UPDATE dx_queries SET status=$2, approved_by=CASE WHEN $2='rejected' THEN $3 ELSE approved_by END, decided_at=now(),
		decision_note=$4, finished_at=now() WHERE id=$1`, id, status, actor, note); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.query."+status, "data_query:"+id, "success",
		map[string]any{"requested_by": q.RequestedBy, "note": note}); err != nil {
		return nil, err
	}
	return s.Query(ctx, tx, id, true)
}

// ---- Export and import (CAP-DAT-008) ----

// CSV renders a succeeded query's result as CSV. Masked values stay masked; results produced
// unmasked are only exported to callers who may unmask.
func (s *Service) CSV(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, canUnmask bool) ([]byte, error) {
	q, err := s.Query(ctx, tx, id, canUnmask)
	if err != nil {
		return nil, err
	}
	if q.Withheld {
		return nil, forbidden("this result was produced unmasked; exporting it needs data:unmask")
	}
	if q.Status != "succeeded" || len(q.Result) == 0 {
		return nil, conflict("query has no result to export")
	}
	var r provider.QueryResult
	if err := json.Unmarshal(q.Result, &r); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	head := make([]string, len(r.Columns))
	for i, c := range r.Columns {
		head[i] = c.Name
	}
	_ = w.Write(head)
	for _, row := range r.Rows {
		rec := make([]string, len(row))
		for i, v := range row {
			if v != nil {
				rec[i] = csvSafe(*v)
			}
		}
		_ = w.Write(rec)
	}
	w.Flush()
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "data.query.exported", "data_query:"+id, "success",
		map[string]any{"rows": len(r.Rows), "format": "csv", "masked_columns": len(q.Masked)}); err != nil {
		return nil, err
	}
	return buf.Bytes(), w.Error()
}

// csvSafe neutralises spreadsheet formula injection in exported cells.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	if strings.ContainsRune("=+@\t\r", rune(v[0])) || (v[0] == '-' && (len(v) == 1 || v[1] < '0' || v[1] > '9')) {
		return "'" + v
	}
	return v
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,62}$`)

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// ImportInput imports CSV rows into a table as one approved INSERT.
type ImportInput struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
	CSV    string `json:"csv"`
	Reason string `json:"reason"`
	// NullEmpty turns empty cells into NULL instead of empty strings.
	NullEmpty bool `json:"null_empty"`
}

// Import turns CSV (header row = column names) into a single INSERT statement and submits it as
// a write, so it goes through the same approval as any other write.
func (s *Service) Import(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, corrID string, perms Perms, profileID string, in ImportInput) (*Query, error) {
	if in.Schema == "" {
		in.Schema = "public"
	}
	if !identRe.MatchString(in.Schema) || !identRe.MatchString(in.Table) {
		return nil, bad("schema and table must be plain identifiers")
	}
	if len(in.CSV) > 150<<10 {
		return nil, bad("CSV imports are limited to 150KiB per request; split larger files")
	}
	recs, err := csv.NewReader(strings.NewReader(in.CSV)).ReadAll()
	if err != nil {
		return nil, bad("invalid CSV: %v", err)
	}
	if len(recs) < 2 {
		return nil, bad("CSV needs a header row and at least one data row")
	}
	cols := make([]string, len(recs[0]))
	for i, c := range recs[0] {
		c = strings.TrimSpace(c)
		if !identRe.MatchString(c) {
			return nil, bad("column %q is not a plain identifier", c)
		}
		cols[i] = quoteIdent(c)
	}
	var b strings.Builder
	b.WriteString("INSERT INTO " + quoteIdent(in.Schema) + "." + quoteIdent(in.Table) + " (" + strings.Join(cols, ", ") + ") VALUES ")
	for i, rec := range recs[1:] {
		if len(rec) != len(cols) {
			return nil, bad("row %d has %d values, expected %d", i+2, len(rec), len(cols))
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("(")
		for j, v := range rec {
			if j > 0 {
				b.WriteString(", ")
			}
			if in.NullEmpty && v == "" {
				b.WriteString("NULL")
			} else {
				b.WriteString(quoteLiteral(v))
			}
		}
		b.WriteString(")")
	}
	reason := in.Reason
	if reason == "" {
		reason = "CSV import"
	}
	return s.Submit(ctx, tx, tenantID, cellID, actor, corrID, perms, profileID, "import", QueryInput{SQL: b.String(), Reason: reason})
}

// ---- Saved queries ----

// Saved is a named statement on a profile.
type Saved struct {
	ID        string    `json:"id"`
	ProfileID string    `json:"profile_id"`
	Name      string    `json:"name"`
	SQL       string    `json:"sql"`
	Kind      string    `json:"kind"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// SaveQuery stores a named statement (it is classified, not run).
func (s *Service) SaveQuery(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, profileID, name, sql string) (*Saved, error) {
	if _, err := s.Profile(ctx, tx, profileID); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, bad("name is required (at most 100 characters)")
	}
	v, err := Classify(sql)
	if err != nil {
		return nil, err
	}
	x := &Saved{ID: ids.New(), ProfileID: profileID, Name: name, SQL: sql, Kind: v.Kind, CreatedBy: actor}
	if err := tx.QueryRow(ctx, `INSERT INTO dx_saved (id, tenant_id, cell_id, profile_id, name, sql, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (profile_id, name) DO UPDATE SET sql=EXCLUDED.sql, created_by=EXCLUDED.created_by RETURNING id::text, created_at`,
		x.ID, tenantID, cellID, profileID, name, sql, actor).Scan(&x.ID, &x.CreatedAt); err != nil {
		return nil, err
	}
	return x, nil
}

// SavedQueries lists a profile's saved statements.
func (s *Service) SavedQueries(ctx context.Context, tx pgx.Tx, profileID string) ([]Saved, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, profile_id::text, name, sql, created_by, created_at FROM dx_saved WHERE profile_id=$1 ORDER BY name`, profileID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Saved, error) {
		var x Saved
		err := r.Scan(&x.ID, &x.ProfileID, &x.Name, &x.SQL, &x.CreatedBy, &x.CreatedAt)
		if v, e := Classify(x.SQL); e == nil {
			x.Kind = v.Kind
		}
		return x, err
	})
}

// DeleteSaved removes a saved statement.
func (s *Service) DeleteSaved(ctx context.Context, tx pgx.Tx, id string) error {
	if !ids.Valid(id) {
		return notFound("saved query")
	}
	tag, err := tx.Exec(ctx, `DELETE FROM dx_saved WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return notFound("saved query")
	}
	return err
}

// ---- Job handlers ----

// Register installs the data job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindDataQuery, workflow.Handler{OnSuccess: s.onQuery, OnFailure: s.onQueryFailed})
	s.Engine.Register(jobs.KindDataSchema, workflow.Handler{OnSuccess: s.onSnapshot, OnFailure: s.onSnapshotFailed, Replayable: true})
	s.Engine.Register(jobs.KindDataHealth, workflow.Handler{OnSuccess: s.onSnapshot, OnFailure: s.onSnapshotFailed, Replayable: true})
	s.Engine.Register(jobs.KindMsgOverview, workflow.Handler{OnSuccess: s.onMsg, OnFailure: s.onMsgFailed, Replayable: true})
	s.Engine.Register(jobs.KindMsgPeek, workflow.Handler{OnSuccess: s.onMsg, OnFailure: s.onMsgFailed})
}

func (s *Service) onQuery(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.DataInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var r provider.QueryResult
	if err := json.Unmarshal(result, &r); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE dx_queries SET status='succeeded', result=$2, row_count=$3, duration_ms=$4, finished_at=now() WHERE id=$1`,
		in.QueryID, result, r.RowCount, r.DurationMS); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	return s.audit(ctx, tx, job.TenantID, job.CellID, "worker", "data.query.completed", "data_query:"+in.QueryID, "success",
		map[string]any{"rows": r.RowCount, "command_tag": r.CommandTag, "truncated": r.Truncated, "write": in.Query != nil && in.Query.Write, "duration_ms": r.DurationMS})
}

func (s *Service) onQueryFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.DataInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE dx_queries SET status='failed', error=$2, finished_at=now() WHERE id=$1`, in.QueryID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	return s.audit(ctx, tx, job.TenantID, job.CellID, "worker", "data.query.failed", "data_query:"+in.QueryID, "failure",
		map[string]any{"class": class, "error": msg})
}

func (s *Service) onSnapshot(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.DataInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var profileID string
	if err := tx.QueryRow(ctx, `UPDATE dx_snapshots SET status='succeeded', report=$2, error=NULL, finished_at=now() WHERE id=$1 RETURNING profile_id::text`,
		in.QueryID, result).Scan(&profileID); err != nil {
		return err
	}
	payload := map[string]any{"snapshot_id": in.QueryID}
	if job.Kind == jobs.KindDataSchema {
		var sc provider.DataSchema
		if err := json.Unmarshal(result, &sc); err != nil {
			return err
		}
		n, err := s.autoClassify(ctx, tx, job.TenantID, job.CellID, profileID, &sc)
		if err != nil {
			return err
		}
		tables := 0
		for _, x := range sc.Schemas {
			tables += len(x.Tables)
		}
		payload["tables"], payload["auto_classified"] = tables, n
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	return s.audit(ctx, tx, job.TenantID, job.CellID, "worker", job.Kind+".completed", "data_profile:"+profileID, "success", payload)
}

func (s *Service) onSnapshotFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.DataInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE dx_snapshots SET status='failed', error=$2, finished_at=now() WHERE id=$1`, in.QueryID, msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
