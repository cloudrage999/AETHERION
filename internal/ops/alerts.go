package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/clip"
)

// ---- alert routing rules (CAP-OBS-006/011) ----

var sevRank = map[string]int{"info": 0, "warning": 1, "high": 2, "critical": 3}

// RuleMatch selects alerts. Empty fields match everything.
type RuleMatch struct {
	Source      string            `json:"source,omitempty"`
	MinSeverity string            `json:"min_severity,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Service     string            `json:"service,omitempty"` // service name the alert names
}

// Rule routes matching alerts: to a service, to an escalation policy, into an incident or a
// task, with a runbook, or suppressed. The lowest priority number that matches wins.
type Rule struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Priority           int       `json:"priority"`
	Match              RuleMatch `json:"match"`
	ServiceID          *string   `json:"service_id,omitempty"`
	EscalationPolicyID *string   `json:"escalation_policy_id,omitempty"`
	RunbookID          *string   `json:"runbook_id,omitempty"`
	CreateIncident     bool      `json:"create_incident"`
	IncidentSeverity   *string   `json:"incident_severity,omitempty"`
	CreateTask         bool      `json:"create_task"`
	Suppress           bool      `json:"suppress"`
	Enabled            bool      `json:"enabled"`
	CreatedBy          string    `json:"created_by"`
	CreatedAt          time.Time `json:"created_at"`
}

// RuleInput creates or patches a rule (nil pointers unchanged on patch).
type RuleInput struct {
	Name               string     `json:"name"`
	Priority           *int       `json:"priority"`
	Match              *RuleMatch `json:"match"`
	ServiceID          *string    `json:"service_id"`
	EscalationPolicyID *string    `json:"escalation_policy_id"`
	RunbookID          *string    `json:"runbook_id"`
	CreateIncident     *bool      `json:"create_incident"`
	IncidentSeverity   *string    `json:"incident_severity"`
	CreateTask         *bool      `json:"create_task"`
	Suppress           *bool      `json:"suppress"`
	Enabled            *bool      `json:"enabled"`
}

func (s *Service) applyRule(ctx context.Context, tx pgx.Tx, r *Rule, in RuleInput) error {
	if in.Priority != nil {
		r.Priority = *in.Priority
	}
	if r.Priority < 0 || r.Priority > 10000 {
		return bad("priority must be 0-10000")
	}
	if in.Match != nil {
		r.Match = *in.Match
	}
	if r.Match.MinSeverity != "" {
		if _, ok := sevRank[r.Match.MinSeverity]; !ok {
			return bad("match.min_severity must be info, warning, high or critical")
		}
	}
	if len(r.Match.Labels) > 20 {
		return bad("match.labels allows at most 20 labels")
	}
	if in.ServiceID != nil {
		r.ServiceID = emptyToNil(in.ServiceID)
		if r.ServiceID != nil {
			if _, err := s.GetService(ctx, tx, *r.ServiceID); err != nil {
				return bad("service not found")
			}
		}
	}
	if in.EscalationPolicyID != nil {
		r.EscalationPolicyID = emptyToNil(in.EscalationPolicyID)
		if r.EscalationPolicyID != nil {
			if _, err := s.GetPolicy(ctx, tx, *r.EscalationPolicyID); err != nil {
				return bad("escalation policy not found")
			}
		}
	}
	if in.RunbookID != nil {
		r.RunbookID = emptyToNil(in.RunbookID)
		if r.RunbookID != nil {
			if _, err := s.GetRunbook(ctx, tx, *r.RunbookID); err != nil {
				return bad("runbook not found")
			}
		}
	}
	if in.CreateIncident != nil {
		r.CreateIncident = *in.CreateIncident
	}
	if in.IncidentSeverity != nil {
		r.IncidentSeverity = emptyToNil(in.IncidentSeverity)
		if r.IncidentSeverity != nil && !validSev(*r.IncidentSeverity) {
			return bad("incident_severity must be sev1-sev4")
		}
	}
	if in.CreateTask != nil {
		r.CreateTask = *in.CreateTask
	}
	if in.Suppress != nil {
		r.Suppress = *in.Suppress
	}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	}
	if r.Suppress && (r.CreateIncident || r.CreateTask) {
		return bad("a suppressing rule cannot also create incidents or tasks")
	}
	return nil
}

// CreateRule stores a routing rule.
func (s *Service) CreateRule(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in RuleInput) (*Rule, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	r := &Rule{Name: in.Name, Priority: 100, Enabled: true}
	if err := s.applyRule(ctx, tx, r, in); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO alert_rules(id,tenant_id,cell_id,name,priority,match,service_id,escalation_policy_id,runbook_id,create_incident,
		incident_severity,create_task,suppress,enabled,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		id, tenantID, cellID, r.Name, r.Priority, r.Match, r.ServiceID, r.EscalationPolicyID, r.RunbookID, r.CreateIncident, r.IncidentSeverity,
		r.CreateTask, r.Suppress, r.Enabled, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a rule named %s already exists", r.Name)
		}
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "alert_rule.created", "alert_rule:"+id, map[string]any{"name": r.Name, "priority": r.Priority,
		"create_incident": r.CreateIncident, "create_task": r.CreateTask, "suppress": r.Suppress}); err != nil {
		return nil, err
	}
	return s.GetRule(ctx, tx, id)
}

// UpdateRule patches a rule.
func (s *Service) UpdateRule(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in RuleInput) (*Rule, error) {
	r, err := s.GetRule(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if in.Name != "" && in.Name != r.Name {
		return nil, bad("name cannot change")
	}
	if err := s.applyRule(ctx, tx, r, in); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_rules SET priority=$2,match=$3,service_id=$4,escalation_policy_id=$5,runbook_id=$6,create_incident=$7,
		incident_severity=$8,create_task=$9,suppress=$10,enabled=$11 WHERE id=$1`, id, r.Priority, r.Match, r.ServiceID, r.EscalationPolicyID,
		r.RunbookID, r.CreateIncident, r.IncidentSeverity, r.CreateTask, r.Suppress, r.Enabled); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "alert_rule.updated", "alert_rule:"+id, map[string]any{"enabled": r.Enabled, "priority": r.Priority}); err != nil {
		return nil, err
	}
	return s.GetRule(ctx, tx, id)
}

const ruleCols = `id,name,priority,match,service_id::text,escalation_policy_id::text,runbook_id::text,create_incident,incident_severity,create_task,suppress,enabled,created_by,created_at`

func scanRule(row pgx.Row) (*Rule, error) {
	r := &Rule{}
	var m []byte
	if err := row.Scan(&r.ID, &r.Name, &r.Priority, &m, &r.ServiceID, &r.EscalationPolicyID, &r.RunbookID, &r.CreateIncident, &r.IncidentSeverity,
		&r.CreateTask, &r.Suppress, &r.Enabled, &r.CreatedBy, &r.CreatedAt); err != nil {
		return nil, err
	}
	return r, json.Unmarshal(m, &r.Match)
}

// GetRule loads a rule.
func (s *Service) GetRule(ctx context.Context, tx pgx.Tx, id string) (*Rule, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	r, err := scanRule(tx.QueryRow(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id=$1`, id))
	return r, db.NotFound(err)
}

// Rules lists rules in evaluation order.
func (s *Service) Rules(ctx context.Context, tx pgx.Tx) ([]Rule, error) {
	rows, err := tx.Query(ctx, `SELECT `+ruleCols+` FROM alert_rules ORDER BY priority, created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rule, error) { x, err := scanRule(r); return *x, err })
}

func (m RuleMatch) matches(a *AlertInput, service string) bool {
	if m.Source != "" && m.Source != a.Source {
		return false
	}
	if m.MinSeverity != "" && sevRank[a.Severity] < sevRank[m.MinSeverity] {
		return false
	}
	if m.Service != "" && m.Service != service {
		return false
	}
	for k, v := range m.Labels {
		if a.Labels[k] != v {
			return false
		}
	}
	return true
}

// ---- alerts: ingestion, deduplication and routing ----

// AlertInput is one alert from any source.
type AlertInput struct {
	Fingerprint string            `json:"fingerprint"`
	Source      string            `json:"source"`
	Title       string            `json:"title"`
	Summary     string            `json:"summary"`
	Severity    string            `json:"severity"`
	Labels      map[string]string `json:"labels"`
	Status      string            `json:"status"` // firing (default) | resolved
	Service     string            `json:"service"`
}

// Alert is a stored, deduplicated alert.
type Alert struct {
	ID          string            `json:"id"`
	Fingerprint string            `json:"fingerprint"`
	Source      string            `json:"source"`
	Title       string            `json:"title"`
	Summary     string            `json:"summary"`
	Severity    string            `json:"severity"`
	Labels      map[string]string `json:"labels"`
	Status      string            `json:"status"`
	ServiceID   *string           `json:"service_id,omitempty"`
	Service     *string           `json:"service,omitempty"`
	RuleID      *string           `json:"rule_id,omitempty"`
	Rule        *string           `json:"rule,omitempty"`
	IncidentID  *string           `json:"incident_id,omitempty"`
	Occurrences int               `json:"occurrences"`
	FirstAt     time.Time         `json:"first_at"`
	LastAt      time.Time         `json:"last_at"`
	ResolvedAt  *time.Time        `json:"resolved_at,omitempty"`
	AckedBy     *string           `json:"acked_by,omitempty"`
}

// IngestResult says what ingestion did with one alert.
type IngestResult struct {
	Action     string  `json:"action"` // created | deduplicated | suppressed | resolved | ignored
	Alert      *Alert  `json:"alert,omitempty"`
	Rule       *string `json:"rule,omitempty"`
	IncidentID *string `json:"incident_id,omitempty"`
	TaskID     *string `json:"task_id,omitempty"`
	Note       string  `json:"note,omitempty"`
}

// Fingerprint derives a stable dedup key from source, title and sorted labels.
func Fingerprint(source, title string, labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(source + "\x00" + title)
	for _, k := range keys {
		b.WriteString("\x00" + k + "=" + labels[k])
	}
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:16])
}

func normalize(in *AlertInput) error {
	in.Title, in.Source = strings.TrimSpace(in.Title), strings.TrimSpace(in.Source)
	if in.Title == "" || len(in.Title) > 300 {
		return bad("title is required (at most 300 characters)")
	}
	if len(in.Summary) > 4000 {
		in.Summary = clip.Text(in.Summary, 4000)
	}
	if in.Source == "" {
		in.Source = "api"
	}
	if len(in.Source) > 64 {
		return bad("source is at most 64 characters")
	}
	if in.Severity == "" {
		in.Severity = "warning"
	}
	if _, ok := sevRank[in.Severity]; !ok {
		return bad("severity must be info, warning, high or critical")
	}
	if in.Status == "" {
		in.Status = "firing"
	}
	if in.Status != "firing" && in.Status != "resolved" {
		return bad("status must be firing or resolved")
	}
	if len(in.Labels) > 50 {
		return bad("at most 50 labels")
	}
	if in.Labels == nil {
		in.Labels = map[string]string{}
	}
	if in.Service == "" {
		in.Service = in.Labels["service"]
	}
	if in.Fingerprint == "" {
		in.Fingerprint = Fingerprint(in.Source, in.Title, in.Labels)
	}
	if len(in.Fingerprint) > 200 {
		return bad("fingerprint is at most 200 characters")
	}
	return nil
}

// Ingest records one alert: a resolved status closes the open alert with that fingerprint;
// a repeat of an open alert only bumps its count (deduplication); a new alert is routed by
// the first matching enabled rule, which can attach a service, open or join an incident,
// create a task and start a runbook, or suppress it.
func (s *Service) Ingest(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in AlertInput) (*IngestResult, error) {
	if err := normalize(&in); err != nil {
		return nil, err
	}
	now := s.now()
	if in.Status == "resolved" {
		var id string
		var inc *string
		err := tx.QueryRow(ctx, `UPDATE alerts SET status='resolved', resolved_at=$3, last_at=$3 WHERE tenant_id=$1 AND fingerprint=$2 AND status<>'resolved'
			RETURNING id, incident_id::text`, tenantID, in.Fingerprint, now).Scan(&id, &inc)
		if err == pgx.ErrNoRows {
			return &IngestResult{Action: "ignored", Note: "no open alert has this fingerprint"}, nil
		}
		if err != nil {
			return nil, err
		}
		if inc != nil {
			if err := s.addEvent(ctx, tx, tenantID, cellID, *inc, actor, "alert_resolved", "Alert resolved: "+in.Title, map[string]any{"alert_id": id}); err != nil {
				return nil, err
			}
		}
		a, err := s.GetAlert(ctx, tx, id)
		return &IngestResult{Action: "resolved", Alert: a, IncidentID: inc}, err
	}
	var existing string
	err := tx.QueryRow(ctx, `UPDATE alerts SET occurrences=occurrences+1, last_at=$3, summary=$4,
		severity=CASE WHEN $5 > (CASE severity WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END) THEN $6 ELSE severity END
		WHERE tenant_id=$1 AND fingerprint=$2 AND status<>'resolved' RETURNING id`, tenantID, in.Fingerprint, now, in.Summary, sevRank[in.Severity], in.Severity).Scan(&existing)
	if err == nil {
		a, err := s.GetAlert(ctx, tx, existing)
		return &IngestResult{Action: "deduplicated", Alert: a, IncidentID: a.IncidentID}, err
	}
	if err != pgx.ErrNoRows {
		return nil, err
	}
	res := &IngestResult{Action: "created"}
	var serviceID *string
	if in.Service != "" {
		var sid string
		if err := tx.QueryRow(ctx, `SELECT id FROM ops_services WHERE name=$1`, in.Service).Scan(&sid); err == nil {
			serviceID = &sid
		} else {
			res.Note = fmt.Sprintf("service %q is not registered; alert left unassigned", in.Service)
		}
	}
	rules, err := s.Rules(ctx, tx)
	if err != nil {
		return nil, err
	}
	var rule *Rule
	for i := range rules {
		if rules[i].Enabled && rules[i].Match.matches(&in, in.Service) {
			rule = &rules[i]
			break
		}
	}
	status := "firing"
	var ruleID *string
	if rule != nil {
		ruleID, res.Rule = &rule.ID, &rule.Name
		if rule.ServiceID != nil && serviceID == nil {
			serviceID = rule.ServiceID
		}
		if rule.Suppress {
			status, res.Action = "suppressed", "suppressed"
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO alerts(id,tenant_id,cell_id,fingerprint,source,title,summary,severity,labels,status,service_id,rule_id,first_at,last_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13)`, id, tenantID, cellID, in.Fingerprint, in.Source, in.Title, in.Summary, in.Severity,
		in.Labels, status, serviceID, ruleID, now); err != nil {
		return nil, err
	}
	if rule != nil && !rule.Suppress {
		if rule.CreateIncident {
			incID, err := s.incidentForAlert(ctx, tx, tenantID, cellID, actor, rule, serviceID, id, &in)
			if err != nil {
				return nil, err
			}
			res.IncidentID = &incID
		}
		if rule.CreateTask {
			var owner *string
			if serviceID != nil {
				_ = tx.QueryRow(ctx, `SELECT owner_id::text FROM ops_services WHERE id=$1`, *serviceID).Scan(&owner)
			}
			t, err := s.CreateTask(ctx, tx, tenantID, cellID, actor, TaskInput{Title: "Investigate alert: " + in.Title, Description: in.Summary,
				OwnerID: owner, IncidentID: res.IncidentID}, "alert_rule", &id)
			if err != nil {
				return nil, err
			}
			res.TaskID = &t.ID
		}
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "alert.created", "alert:"+id, map[string]any{"fingerprint": in.Fingerprint, "source": in.Source,
		"severity": in.Severity, "status": status, "rule": res.Rule}); err != nil {
		return nil, err
	}
	res.Alert, err = s.GetAlert(ctx, tx, id)
	return res, err
}

// incidentForAlert groups the alert into the open incident opened by the same rule for the
// same service, or opens a new one.
func (s *Service) incidentForAlert(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, rule *Rule, serviceID *string, alertID string, in *AlertInput) (string, error) {
	var incID string
	err := tx.QueryRow(ctx, `SELECT i.id FROM incidents i JOIN alerts a ON a.incident_id=i.id
		WHERE a.rule_id=$1 AND a.service_id IS NOT DISTINCT FROM $2 AND i.status IN ('triggered','acknowledged','mitigated')
		ORDER BY i.started_at DESC LIMIT 1`, rule.ID, serviceID).Scan(&incID)
	if err == nil {
		if _, err := tx.Exec(ctx, `UPDATE alerts SET incident_id=$2 WHERE id=$1`, alertID, incID); err != nil {
			return "", err
		}
		return incID, s.addEvent(ctx, tx, tenantID, cellID, incID, actor, "alert", "Alert grouped into incident: "+in.Title,
			map[string]any{"alert_id": alertID, "severity": in.Severity})
	}
	if err != pgx.ErrNoRows {
		return "", err
	}
	sev := map[string]string{"critical": "sev2", "high": "sev3", "warning": "sev4", "info": "sev4"}[in.Severity]
	if rule.IncidentSeverity != nil {
		sev = *rule.IncidentSeverity
	}
	inc, err := s.OpenIncident(ctx, tx, tenantID, cellID, actor, IncidentInput{Title: in.Title, Severity: sev, ServiceID: serviceID,
		EscalationPolicyID: rule.EscalationPolicyID, Summary: in.Summary}, &alertID)
	if err != nil {
		return "", err
	}
	if rule.RunbookID != nil {
		if _, err := s.StartRunbook(ctx, tx, tenantID, cellID, "system:alert-router", inc.ID, *rule.RunbookID); err != nil {
			return "", err
		}
	}
	return inc.ID, nil
}

const alertCols = `a.id,a.fingerprint,a.source,a.title,a.summary,a.severity,a.labels,a.status,a.service_id::text,s.name,a.rule_id::text,r.name,
	a.incident_id::text,a.occurrences,a.first_at,a.last_at,a.resolved_at,a.acked_by`

const alertFrom = ` FROM alerts a LEFT JOIN ops_services s ON s.id=a.service_id LEFT JOIN alert_rules r ON r.id=a.rule_id`

func scanAlert(row pgx.Row) (*Alert, error) {
	a := &Alert{}
	err := row.Scan(&a.ID, &a.Fingerprint, &a.Source, &a.Title, &a.Summary, &a.Severity, &a.Labels, &a.Status, &a.ServiceID, &a.Service,
		&a.RuleID, &a.Rule, &a.IncidentID, &a.Occurrences, &a.FirstAt, &a.LastAt, &a.ResolvedAt, &a.AckedBy)
	return a, err
}

// GetAlert loads an alert.
func (s *Service) GetAlert(ctx context.Context, tx pgx.Tx, id string) (*Alert, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	a, err := scanAlert(tx.QueryRow(ctx, `SELECT `+alertCols+alertFrom+` WHERE a.id=$1`, id))
	return a, db.NotFound(err)
}

// AlertFilter narrows Alerts.
type AlertFilter struct {
	Before     string // id of the last entry of the previous page
	Status     string
	ServiceID  string
	IncidentID string
	Limit      int
}

// Alerts lists alerts, most recent first.
func (s *Service) Alerts(ctx context.Context, tx pgx.Tx, f AlertFilter) ([]Alert, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+alertCols+alertFrom+` WHERE ($1='' OR a.status=$1) AND ($2='' OR a.service_id::text=$2)
		AND ($3='' OR a.incident_id::text=$3) AND ($5='' OR (a.last_at,a.id) < (SELECT last_at,id FROM alerts WHERE id=nullif($5,'')::uuid)) ORDER BY a.last_at DESC, a.id DESC LIMIT $4`, f.Status, f.ServiceID, f.IncidentID, f.Limit, f.Before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Alert, error) { a, err := scanAlert(r); return *a, err })
}

// AckAlert records who acknowledged an alert.
func (s *Service) AckAlert(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Alert, error) {
	tag, err := tx.Exec(ctx, `UPDATE alerts SET acked_by=$2 WHERE id::text=$1 AND status<>'resolved' AND acked_by IS NULL`, id, actor)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetAlert(ctx, tx, id); err != nil {
			return nil, err
		}
		return nil, conflict("alert is resolved or already acknowledged")
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "alert.acknowledged", "alert:"+id, nil); err != nil {
		return nil, err
	}
	return s.GetAlert(ctx, tx, id)
}

// ResolveAlert resolves an open alert by id.
func (s *Service) ResolveAlert(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*IngestResult, error) {
	a, err := s.GetAlert(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if a.Status == "resolved" {
		return nil, conflict("alert is already resolved")
	}
	return s.Ingest(ctx, tx, tenantID, cellID, actor, AlertInput{Fingerprint: a.Fingerprint, Source: a.Source, Title: a.Title, Severity: a.Severity, Status: "resolved"})
}

// AlertmanagerPayload is the Prometheus Alertmanager webhook body (version 4).
type AlertmanagerPayload struct {
	Version string `json:"version"`
	Status  string `json:"status"`
	Alerts  []struct {
		Status      string            `json:"status"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
		Fingerprint string            `json:"fingerprint"`
	} `json:"alerts"`
}

// FromAlertmanager converts an Alertmanager webhook into alert inputs.
func FromAlertmanager(p AlertmanagerPayload) ([]AlertInput, error) {
	if len(p.Alerts) == 0 || len(p.Alerts) > 500 {
		return nil, bad("payload must carry 1-500 alerts")
	}
	out := make([]AlertInput, 0, len(p.Alerts))
	for _, a := range p.Alerts {
		sev := "info"
		switch strings.ToLower(a.Labels["severity"]) {
		case "critical", "page", "p1":
			sev = "critical"
		case "high", "error", "major", "p2":
			sev = "high"
		case "warning", "warn", "minor", "p3":
			sev = "warning"
		}
		title := a.Annotations["summary"]
		if title == "" {
			title = a.Labels["alertname"]
		}
		fp := a.Fingerprint
		if fp != "" {
			fp = "alertmanager:" + fp
		}
		out = append(out, AlertInput{Fingerprint: fp, Source: "alertmanager", Title: title, Summary: a.Annotations["description"],
			Severity: sev, Labels: a.Labels, Status: a.Status})
	}
	return out, nil
}

// ---- platform events become alerts ----

// Register subscribes the alert source for AETHERION's own operational events: failed
// backups, restore tests, discoveries, changes and migration runs open alerts, and the
// matching success resolves them.
func (s *Service) Register(d *events.Dispatcher) {
	d.Subscribe("ops-alerts", "", s.handleEvent)
}

func (s *Service) handleEvent(ctx context.Context, e events.Event) error {
	var p map[string]any
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		return nil
	}
	str := func(k string) string { v, _ := p[k].(string); return v }
	var in *AlertInput
	switch e.Type {
	case "backup.failed":
		in = &AlertInput{Fingerprint: "aetherion:backup:" + str("connection_id"), Title: "Backup failed", Summary: str("error"), Severity: "high",
			Labels: map[string]string{"kind": "backup", "connection_id": str("connection_id"), "backup_id": str("backup_id")}}
	case "backup.completed":
		in = &AlertInput{Fingerprint: "aetherion:backup:" + str("connection_id"), Title: "Backup failed", Status: "resolved"}
	case "backup.verified":
		if ok, _ := p["ok"].(bool); ok {
			in = &AlertInput{Fingerprint: "aetherion:restore-test:" + str("backup_id"), Title: "Restore test failed", Status: "resolved"}
		} else {
			in = &AlertInput{Fingerprint: "aetherion:restore-test:" + str("backup_id"), Title: "Restore test failed", Summary: str("error"), Severity: "high",
				Labels: map[string]string{"kind": "restore_test", "backup_id": str("backup_id")}}
		}
	case "discovery.failed":
		in = &AlertInput{Fingerprint: "aetherion:discovery:" + str("connection_id"), Title: "Discovery failed", Summary: str("error"), Severity: "warning",
			Labels: map[string]string{"kind": "discovery", "connection_id": str("connection_id")}}
	case "discovery.completed":
		in = &AlertInput{Fingerprint: "aetherion:discovery:" + str("connection_id"), Title: "Discovery failed", Status: "resolved"}
	case "change.status_changed":
		switch to := str("to"); to {
		case "failed", "verification_failed", "partially_applied":
			in = &AlertInput{Fingerprint: "aetherion:change:" + str("change_id"), Title: "Change " + strings.ReplaceAll(to, "_", " "), Summary: str("note"),
				Severity: map[bool]string{true: "critical", false: "high"}[to == "partially_applied"],
				Labels:   map[string]string{"kind": "change", "change_id": str("change_id"), "status": to}}
		}
	case "migration.run_finished":
		if str("status") == "failed" {
			in = &AlertInput{Fingerprint: "aetherion:migration:" + str("migration_id"), Title: "Migration " + str("kind") + " run failed", Severity: "high",
				Labels: map[string]string{"kind": "migration", "migration_id": str("migration_id"), "run_id": str("run_id")}}
		}
	}
	if in == nil {
		return nil
	}
	in.Source = "aetherion"
	return s.DB.InTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
		_, err := s.Ingest(ctx, tx, e.TenantID, e.CellID, "system:ops-alerts", *in)
		var oe *Error
		if errors.As(err, &oe) {
			return nil // invalid input is not retried
		}
		return err
	})
}
