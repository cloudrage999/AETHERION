// Package finops imports cost data, attributes it, and runs budgets, provisioning guards,
// waste detection and optimisation recommendations (CAP-FIN-*, RES-010, RPF-007).
//
// Two rules hold everywhere: actuals and estimates are never added together (every read
// groups by kind), and amounts are never converted between currencies.
package finops

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code    int
	Msg     string
	Details map[string]any
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{Code: 400, Msg: fmt.Sprintf(f, a...)} }

var (
	currencyRe = regexp.MustCompile(`^[A-Z]{3}$`)
	sourceRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// MaxRecords bounds one import.
const MaxRecords = 20000

// Record is one cost line as submitted.
type Record struct {
	Key           string            `json:"key"`
	PeriodStart   time.Time         `json:"period_start"`
	PeriodEnd     time.Time         `json:"period_end"`
	Amount        float64           `json:"amount"`
	Currency      string            `json:"currency,omitempty"`
	Confidence    string            `json:"confidence,omitempty"`
	EntityID      string            `json:"entity_id,omitempty"`
	ResourceID    string            `json:"resource_id,omitempty"`
	ConnectionID  string            `json:"connection_id,omitempty"`
	EnvironmentID string            `json:"environment_id,omitempty"`
	Project       string            `json:"project,omitempty"` // project slug or id
	Team          string            `json:"team,omitempty"`
	Product       string            `json:"product,omitempty"`
	Service       string            `json:"service,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	// ProviderRef attributes the line to the discovered entity with this provider reference
	// (for example a cloud resource ID from a cost export) when entity_id is not given.
	ProviderRef string `json:"provider_ref,omitempty"`
	// TagProject is a project taken from a resource tag in a cost export. Unlike project, an
	// unknown value leaves the line unattributed (kept as a label) instead of rejecting it.
	TagProject string `json:"-"`
}

// Import is a batch of cost data from one source (CAP-FIN-001).
type Import struct {
	Source      string   `json:"source"`
	Kind        string   `json:"kind"` // actual | estimate
	Currency    string   `json:"currency"`
	Granularity string   `json:"granularity"` // hour | day | month
	Confidence  string   `json:"confidence,omitempty"`
	Records     []Record `json:"records"`
	Format      string   `json:"-"`
}

// RowError explains a rejected row.
type RowError struct {
	Row   int    `json:"row"`
	Key   string `json:"key,omitempty"`
	Error string `json:"error"`
}

// ImportResult summarises an import.
type ImportResult struct {
	ID       string     `json:"id"`
	Source   string     `json:"source"`
	Kind     string     `json:"kind"`
	Accepted int        `json:"accepted"`
	Updated  int        `json:"updated"`
	Rejected int        `json:"rejected"`
	Errors   []RowError `json:"errors"`
	Alerts   []Alert    `json:"alerts"`
}

// Service is the finops module.
type Service struct {
	// DB and TeardownEnvironment are needed only for automatic remediation (CAP-FIN-014).
	DB                  *db.DB
	TeardownEnvironment func(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, actor, reason, requestID string) (status string, err error)
	Log                 *slog.Logger
}

// ParseCSV reads cost rows with a header. Recognised columns: key, period_start, period_end,
// amount, currency, confidence, entity_id, resource_id, connection_id, environment_id,
// project, team, product, service; any other column becomes a label.
func ParseCSV(r io.Reader) ([]Record, []RowError, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	head, err := cr.Read()
	if err != nil {
		return nil, nil, bad("csv: %v", err)
	}
	for i := range head {
		head[i] = strings.ToLower(strings.TrimSpace(head[i]))
	}
	var out []Record
	var errs []RowError
	row := 1
	for {
		f, err := cr.Read()
		if err == io.EOF {
			break
		}
		row++
		if err != nil {
			errs = append(errs, RowError{Row: row, Error: err.Error()})
			continue
		}
		if len(out)+len(errs) >= MaxRecords {
			return nil, nil, bad("import is limited to %d rows", MaxRecords)
		}
		rec := Record{Labels: map[string]string{}}
		var perr error
		for i, h := range head {
			if i >= len(f) {
				break
			}
			v := strings.TrimSpace(f[i])
			switch h {
			case "key":
				rec.Key = v
			case "period_start":
				rec.PeriodStart, perr = parseTime(v)
			case "period_end":
				rec.PeriodEnd, perr = parseTime(v)
			case "amount":
				rec.Amount, perr = strconv.ParseFloat(v, 64)
			case "currency":
				rec.Currency = v
			case "confidence":
				rec.Confidence = v
			case "entity_id":
				rec.EntityID = v
			case "resource_id":
				rec.ResourceID = v
			case "connection_id":
				rec.ConnectionID = v
			case "environment_id":
				rec.EnvironmentID = v
			case "project":
				rec.Project = v
			case "team":
				rec.Team = v
			case "product":
				rec.Product = v
			case "service":
				rec.Service = v
			default:
				if v != "" && len(rec.Labels) < 20 {
					rec.Labels[h] = v
				}
			}
			if perr != nil {
				break
			}
		}
		if perr != nil {
			errs = append(errs, RowError{Row: row, Key: rec.Key, Error: perr.Error()})
			continue
		}
		out = append(out, rec)
	}
	return out, errs, nil
}

func parseTime(v string) (time.Time, error) {
	for _, l := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(l, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid time %q (RFC 3339 or YYYY-MM-DD)", v)
}

// Import validates, attributes and upserts records, then evaluates budgets. Idempotent per
// (source, kind, key): re-importing a corrected line updates it.
func (s *Service) Import(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Import, pre []RowError) (*ImportResult, error) {
	if !sourceRe.MatchString(in.Source) {
		return nil, bad("source must be 1-64 lowercase letters, digits, dot, dash or underscore")
	}
	if in.Kind != "actual" && in.Kind != "estimate" {
		return nil, bad("kind must be actual or estimate")
	}
	if in.Granularity == "" {
		in.Granularity = "day"
	}
	if in.Granularity != "hour" && in.Granularity != "day" && in.Granularity != "month" {
		return nil, bad("granularity must be hour, day or month")
	}
	if in.Currency != "" && !currencyRe.MatchString(in.Currency) {
		return nil, bad("currency must be an ISO 4217 code such as EUR")
	}
	if in.Confidence == "" {
		in.Confidence = map[string]string{"actual": "high", "estimate": "medium"}[in.Kind]
	}
	if len(in.Records) == 0 && len(pre) == 0 {
		return nil, bad("no records")
	}
	if len(in.Records) > MaxRecords {
		return nil, bad("import is limited to %d rows", MaxRecords)
	}
	if in.Format == "" {
		in.Format = "json"
	}
	res := &ImportResult{ID: ids.New(), Source: in.Source, Kind: in.Kind, Errors: append([]RowError{}, pre...)}
	if _, err := tx.Exec(ctx, `INSERT INTO cost_imports(id,tenant_id,cell_id,source,kind,format,imported_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		res.ID, tenantID, cellID, in.Source, in.Kind, in.Format, actor); err != nil {
		return nil, err
	}
	projects := map[string]string{}
	for i, r := range in.Records {
		row := i + 1
		if err := s.importOne(ctx, tx, tenantID, cellID, res, in, r, projects); err != nil {
			var fe *Error
			if !errors.As(err, &fe) {
				return nil, err
			}
			res.Errors = append(res.Errors, RowError{Row: row, Key: r.Key, Error: fe.Msg})
		}
	}
	res.Rejected = len(res.Errors)
	if len(res.Errors) > 200 {
		res.Errors = res.Errors[:200]
	}
	if _, err := tx.Exec(ctx, `UPDATE cost_imports SET accepted=$2, updated=$3, rejected=$4, errors=$5 WHERE id=$1`,
		res.ID, res.Accepted, res.Updated, res.Rejected, res.Errors); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "cost.import", Target: "cost_import:" + res.ID,
		Outcome: "success", Payload: map[string]any{"source": in.Source, "kind": in.Kind, "accepted": res.Accepted, "updated": res.Updated, "rejected": res.Rejected}}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "cost.imported", res.ID, "", map[string]any{"import_id": res.ID, "source": in.Source,
		"kind": in.Kind, "accepted": res.Accepted, "updated": res.Updated, "rejected": res.Rejected}); err != nil {
		return nil, err
	}
	if in.Kind == "actual" {
		alerts, err := s.Evaluate(ctx, tx, tenantID, cellID, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		res.Alerts = alerts
	}
	if res.Alerts == nil {
		res.Alerts = []Alert{}
	}
	return res, nil
}

func validUUID(v string) bool { return v == "" || ids.Valid(v) }

func (s *Service) importOne(ctx context.Context, tx pgx.Tx, tenantID, cellID string, res *ImportResult, in Import, r Record, projects map[string]string) error {
	if r.Key == "" || len(r.Key) > 200 {
		return bad("key is required (max 200 chars)")
	}
	if r.PeriodStart.IsZero() || r.PeriodEnd.IsZero() || !r.PeriodEnd.After(r.PeriodStart) {
		return bad("period_end must be after period_start")
	}
	if r.PeriodEnd.Sub(r.PeriodStart) > 32*24*time.Hour {
		return bad("a record covers at most one month")
	}
	if math.IsNaN(r.Amount) || math.IsInf(r.Amount, 0) || r.Amount < 0 || r.Amount > 1e12 {
		return bad("amount must be a non-negative number")
	}
	cur := r.Currency
	if cur == "" {
		cur = in.Currency
	}
	if !currencyRe.MatchString(cur) {
		return bad("currency missing or not an ISO 4217 code")
	}
	conf := r.Confidence
	if conf == "" {
		conf = in.Confidence
	}
	if conf != "high" && conf != "medium" && conf != "low" {
		return bad("confidence must be high, medium or low")
	}
	for _, v := range []string{r.EntityID, r.ResourceID, r.ConnectionID, r.EnvironmentID} {
		if !validUUID(v) {
			return bad("invalid id %q", v)
		}
	}
	if len(r.Team) > 100 || len(r.Product) > 100 || len(r.Service) > 100 {
		return bad("team, product and service are at most 100 chars")
	}
	// Attribution: direct project, else inherited from entity, resource allocation or environment.
	nullable := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	entity, resource, conn, env := nullable(r.EntityID), nullable(r.ResourceID), nullable(r.ConnectionID), nullable(r.EnvironmentID)
	var project *string
	method := "unattributed"
	exists := func(table string, id *string) error {
		if id == nil {
			return nil
		}
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT true FROM `+table+` WHERE id=$1`, *id).Scan(&ok); err != nil {
			return bad("%s %s not found", strings.TrimSuffix(table, "s"), *id)
		}
		return nil
	}
	for t, id := range map[string]*string{"entities": entity, "resources": resource, "connections": conn, "environments": env} {
		if err := exists(t, id); err != nil {
			return err
		}
	}
	if r.Project != "" {
		pid, ok := projects[r.Project]
		if !ok {
			err := tx.QueryRow(ctx, `SELECT id::text FROM projects WHERE slug=$1 OR id::text=$1`, r.Project).Scan(&pid)
			if err != nil {
				return bad("project %q not found", r.Project)
			}
			projects[r.Project] = pid
		}
		project, method = &pid, "direct"
	}
	if project == nil && r.TagProject != "" {
		var pid string
		if tx.QueryRow(ctx, `SELECT id::text FROM projects WHERE slug=$1 OR id::text=$1`, r.TagProject).Scan(&pid) == nil {
			project, method = &pid, "direct"
		}
	}
	if entity == nil && r.ProviderRef != "" && len(r.ProviderRef) <= 1024 {
		var eid string
		if tx.QueryRow(ctx, `SELECT id::text FROM entities WHERE provider_ref=$1 ORDER BY last_seen DESC LIMIT 1`, r.ProviderRef).Scan(&eid) == nil {
			entity = &eid
		}
	}
	if project == nil && entity != nil {
		var pid *string
		_ = tx.QueryRow(ctx, `SELECT project_id::text, connection_id::text FROM entities WHERE id=$1`, *entity).Scan(&pid, &conn)
		if pid != nil {
			project, method = pid, "entity"
		}
	}
	if project == nil && resource != nil {
		var pid string
		if tx.QueryRow(ctx, `SELECT project_id::text FROM resource_allocations WHERE resource_id=$1 AND status='active' ORDER BY created_at LIMIT 1`, *resource).Scan(&pid) == nil {
			project, method = &pid, "resource"
		}
	}
	if project == nil && env != nil {
		var pid *string
		_ = tx.QueryRow(ctx, `SELECT project_id::text FROM environments WHERE id=$1`, *env).Scan(&pid)
		if pid != nil {
			project, method = pid, "environment"
		}
	}
	if method == "unattributed" && (r.Team != "" || r.Product != "" || r.Service != "") {
		method = "direct"
	}
	labels := r.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	var inserted bool
	err := tx.QueryRow(ctx, `INSERT INTO cost_records(id,tenant_id,cell_id,import_id,source,external_key,kind,period_start,period_end,granularity,currency,amount,
			confidence,entity_id,resource_id,connection_id,environment_id,project_id,team,product,service,attribution,labels)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
		ON CONFLICT (tenant_id,source,kind,external_key) DO UPDATE SET import_id=EXCLUDED.import_id, period_start=EXCLUDED.period_start,
			period_end=EXCLUDED.period_end, granularity=EXCLUDED.granularity, currency=EXCLUDED.currency, amount=EXCLUDED.amount,
			confidence=EXCLUDED.confidence, entity_id=EXCLUDED.entity_id, resource_id=EXCLUDED.resource_id, connection_id=EXCLUDED.connection_id,
			environment_id=EXCLUDED.environment_id, project_id=EXCLUDED.project_id, team=EXCLUDED.team, product=EXCLUDED.product,
			service=EXCLUDED.service, attribution=EXCLUDED.attribution, labels=EXCLUDED.labels, imported_at=now()
		RETURNING (xmax = 0)`,
		ids.New(), tenantID, cellID, res.ID, in.Source, r.Key, in.Kind, r.PeriodStart, r.PeriodEnd, in.Granularity, cur, r.Amount, conf,
		entity, resource, conn, env, project, r.Team, r.Product, r.Service, method, labels).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted {
		res.Accepted++
	} else {
		res.Updated++
	}
	return nil
}

// GroupBys are the supported attribution dimensions (CAP-FIN-003).
var GroupBys = map[string]string{
	"project":     `COALESCE(p.slug, '(unattributed)')`,
	"team":        `COALESCE(NULLIF(c.team,''), '(unattributed)')`,
	"product":     `COALESCE(NULLIF(c.product,''), '(unattributed)')`,
	"service":     `COALESCE(NULLIF(c.service,''), '(unattributed)')`,
	"environment": `COALESCE(e.name, '(none)')`,
	"resource":    `COALESCE(r.name, '(none)')`,
	"connection":  `COALESCE(cn.name, '(none)')`,
	"entity":      `COALESCE(en.name, '(none)')`,
	"source":      `c.source`,
	"org":         `'organisation'`,
	"attribution": `c.attribution`,
	"month":       `to_char(date_trunc('month', c.period_start), 'YYYY-MM')`,
}

// ReportRow is one group: actual and estimate stay separate (CAP-FIN-002).
type ReportRow struct {
	Key            string   `json:"key"`
	Currency       string   `json:"currency"`
	Actual         float64  `json:"actual"`
	Estimate       float64  `json:"estimate"`
	ActualRecords  int      `json:"actual_records"`
	EstimateRecord int      `json:"estimate_records"`
	LowConfidence  float64  `json:"low_confidence_actual"`
	Sources        []string `json:"sources"`
}

// Report aggregates cost by a dimension over [from, to).
func (s *Service) Report(ctx context.Context, tx pgx.Tx, groupBy string, from, to time.Time) ([]ReportRow, error) {
	expr, ok := GroupBys[groupBy]
	if !ok {
		return nil, bad("group_by must be one of project, team, product, service, environment, resource, connection, entity, source, org, attribution, month")
	}
	if !to.After(from) || to.Sub(from) > 3*366*24*time.Hour {
		return nil, bad("range must be positive and at most three years")
	}
	rows, err := tx.Query(ctx, `SELECT `+expr+` AS k, c.currency,
			COALESCE(sum(c.amount) FILTER (WHERE c.kind='actual'),0)::float8,
			COALESCE(sum(c.amount) FILTER (WHERE c.kind='estimate'),0)::float8,
			count(*) FILTER (WHERE c.kind='actual'), count(*) FILTER (WHERE c.kind='estimate'),
			COALESCE(sum(c.amount) FILTER (WHERE c.kind='actual' AND c.confidence='low'),0)::float8,
			array_agg(DISTINCT c.source)
		FROM cost_records c
		LEFT JOIN projects p ON p.id=c.project_id LEFT JOIN environments e ON e.id=c.environment_id
		LEFT JOIN resources r ON r.id=c.resource_id LEFT JOIN connections cn ON cn.id=c.connection_id
		LEFT JOIN entities en ON en.id=c.entity_id
		WHERE c.period_start >= $1 AND c.period_start < $2
		GROUP BY 1, 2 ORDER BY 3 DESC, 4 DESC, 1 LIMIT 500`, from, to)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ReportRow, error) {
		var x ReportRow
		err := r.Scan(&x.Key, &x.Currency, &x.Actual, &x.Estimate, &x.ActualRecords, &x.EstimateRecord, &x.LowConfidence, &x.Sources)
		x.Actual, x.Estimate, x.LowConfidence = round2(x.Actual), round2(x.Estimate), round2(x.LowConfidence)
		return x, err
	})
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// ImportSummary is a past import.
type ImportSummary struct {
	ID         string     `json:"id"`
	Source     string     `json:"source"`
	Kind       string     `json:"kind"`
	Format     string     `json:"format"`
	Accepted   int        `json:"accepted"`
	Updated    int        `json:"updated"`
	Rejected   int        `json:"rejected"`
	Errors     []RowError `json:"errors"`
	ImportedBy string     `json:"imported_by"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Imports lists recent imports.
func (s *Service) Imports(ctx context.Context, tx pgx.Tx, before string) ([]ImportSummary, error) {
	rows, err := tx.Query(ctx, `SELECT id,source,kind,format,accepted,updated,rejected,errors,imported_by,created_at FROM cost_imports WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM cost_imports WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ImportSummary, error) {
		var x ImportSummary
		err := r.Scan(&x.ID, &x.Source, &x.Kind, &x.Format, &x.Accepted, &x.Updated, &x.Rejected, &x.Errors, &x.ImportedBy, &x.CreatedAt)
		return x, err
	})
}

// ResourceCost sets the cost attribution fields of a resource (CAP-RES-010).
type ResourceCost struct {
	CostCenter     *string  `json:"cost_center,omitempty"`
	ChargebackCode *string  `json:"chargeback_code,omitempty"`
	MonthlyCost    *float64 `json:"monthly_cost,omitempty"`
	Currency       *string  `json:"currency,omitempty"`
}

// SetResourceCost updates the fields; a monthly cost needs a currency.
func (s *Service) SetResourceCost(ctx context.Context, tx pgx.Tx, resourceID string, rc ResourceCost) (map[string]any, error) {
	var cc, cb, cur string
	var mc *float64
	if err := tx.QueryRow(ctx, `SELECT cost_center, chargeback_code, monthly_cost::float8, cost_currency FROM resources WHERE id=$1`, resourceID).Scan(&cc, &cb, &mc, &cur); err != nil {
		return nil, &Error{Code: 404, Msg: "resource not found"}
	}
	if rc.CostCenter != nil {
		cc = strings.TrimSpace(*rc.CostCenter)
	}
	if rc.ChargebackCode != nil {
		cb = strings.TrimSpace(*rc.ChargebackCode)
	}
	if rc.MonthlyCost != nil {
		if *rc.MonthlyCost < 0 || *rc.MonthlyCost > 1e10 {
			return nil, bad("monthly_cost must be non-negative")
		}
		mc = rc.MonthlyCost
	}
	if rc.Currency != nil {
		cur = *rc.Currency
	}
	if len(cc) > 64 || len(cb) > 64 {
		return nil, bad("cost_center and chargeback_code are at most 64 chars")
	}
	if mc != nil && !currencyRe.MatchString(cur) {
		return nil, bad("a monthly cost needs an ISO 4217 currency")
	}
	if _, err := tx.Exec(ctx, `UPDATE resources SET cost_center=$2, chargeback_code=$3, monthly_cost=$4, cost_currency=$5, updated_at=now() WHERE id=$1`,
		resourceID, cc, cb, mc, cur); err != nil {
		return nil, err
	}
	return map[string]any{"resource_id": resourceID, "cost_center": cc, "chargeback_code": cb, "monthly_cost": mc, "currency": cur}, nil
}
