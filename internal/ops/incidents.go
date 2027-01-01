package ops

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- incidents with timeline and ownership (CAP-OBS-007) ----

func validSev(s string) bool { return s == "sev1" || s == "sev2" || s == "sev3" || s == "sev4" }

// Incident is an operational incident.
type Incident struct {
	ID                 string     `json:"id"`
	Number             int        `json:"number"`
	Title              string     `json:"title"`
	Severity           string     `json:"severity"`
	Status             string     `json:"status"`
	Impact             string     `json:"impact"`
	ServiceID          *string    `json:"service_id,omitempty"`
	Service            *string    `json:"service,omitempty"`
	CommanderID        *string    `json:"commander_id,omitempty"`
	EscalationPolicyID *string    `json:"escalation_policy_id,omitempty"`
	EscalationLevel    int        `json:"escalation_level"`
	NextEscalationAt   *time.Time `json:"next_escalation_at,omitempty"`
	Summary            string     `json:"summary"`
	CreatedBy          string     `json:"created_by"`
	StartedAt          time.Time  `json:"started_at"`
	AcknowledgedAt     *time.Time `json:"acknowledged_at,omitempty"`
	MitigatedAt        *time.Time `json:"mitigated_at,omitempty"`
	ResolvedAt         *time.Time `json:"resolved_at,omitempty"`
	ClosedAt           *time.Time `json:"closed_at,omitempty"`
	EvidenceID         *string    `json:"evidence_id,omitempty"`
	TimeToAckSec       *int64     `json:"time_to_ack_seconds,omitempty"`
	TimeToResolveSec   *int64     `json:"time_to_resolve_seconds,omitempty"`
}

// IncidentInput opens an incident.
type IncidentInput struct {
	Title              string  `json:"title"`
	Severity           string  `json:"severity"`
	Impact             string  `json:"impact"`
	ServiceID          *string `json:"service_id"`
	EscalationPolicyID *string `json:"escalation_policy_id"`
	CommanderID        *string `json:"commander_id"`
	Summary            string  `json:"summary"`
}

// IncidentPatch edits an open incident.
type IncidentPatch struct {
	Title    *string `json:"title"`
	Severity *string `json:"severity"`
	Impact   *string `json:"impact"`
	Summary  *string `json:"summary"`
}

// TimelineEntry is one immutable timeline record.
type TimelineEntry struct {
	ID    string         `json:"id"`
	At    time.Time      `json:"at"`
	Actor string         `json:"actor"`
	Kind  string         `json:"kind"`
	Body  string         `json:"body"`
	Data  map[string]any `json:"data"`
}

func validImpact(s string) bool { return s == "outage" || s == "degraded" || s == "none" }

func (s *Service) addEvent(ctx context.Context, tx pgx.Tx, tenantID, cellID, incidentID, actor, kind, body string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO incident_events(id,tenant_id,cell_id,incident_id,actor,kind,body,data) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		ids.New(), tenantID, cellID, incidentID, actor, kind, body, data)
	return err
}

// OpenIncident opens an incident, links the triggering alert, and pages per the escalation
// policy (the incident's, else its service's), else the service owner.
func (s *Service) OpenIncident(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in IncidentInput, alertID *string) (*Incident, error) {
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || len(in.Title) > 300 {
		return nil, bad("title is required (at most 300 characters)")
	}
	if in.Severity == "" {
		in.Severity = "sev3"
	}
	if !validSev(in.Severity) {
		return nil, bad("severity must be sev1-sev4")
	}
	if in.Impact == "" {
		in.Impact = "degraded"
	}
	if !validImpact(in.Impact) {
		return nil, bad("impact must be outage, degraded or none")
	}
	in.ServiceID, in.EscalationPolicyID, in.CommanderID = emptyToNil(in.ServiceID), emptyToNil(in.EscalationPolicyID), emptyToNil(in.CommanderID)
	var owner *string
	if in.ServiceID != nil {
		sv, err := s.GetService(ctx, tx, *in.ServiceID)
		if err != nil {
			return nil, bad("service not found")
		}
		owner = sv.OwnerID
		if in.EscalationPolicyID == nil {
			in.EscalationPolicyID = sv.EscalationPolicyID
		}
	}
	var policy *Policy
	if in.EscalationPolicyID != nil {
		var err error
		if policy, err = s.GetPolicy(ctx, tx, *in.EscalationPolicyID); err != nil {
			return nil, bad("escalation policy not found")
		}
	}
	if in.CommanderID != nil {
		if err := checkMembers(ctx, tx, []string{*in.CommanderID}); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "incidents:"+tenantID); err != nil {
		return nil, err
	}
	var number int
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(number),0)+1 FROM incidents`).Scan(&number); err != nil {
		return nil, err
	}
	now := s.now()
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO incidents(id,tenant_id,cell_id,number,title,severity,status,impact,service_id,commander_id,escalation_policy_id,summary,created_by,started_at)
		VALUES ($1,$2,$3,$4,$5,$6,'triggered',$7,$8,$9,$10,$11,$12,$13)`, id, tenantID, cellID, number, in.Title, in.Severity, in.Impact, in.ServiceID,
		in.CommanderID, in.EscalationPolicyID, in.Summary, actor, now); err != nil {
		return nil, err
	}
	body := fmt.Sprintf("Incident #%d opened (%s, %s)", number, in.Severity, in.Impact)
	data := map[string]any{"severity": in.Severity}
	if alertID != nil {
		if _, err := tx.Exec(ctx, `UPDATE alerts SET incident_id=$2 WHERE id=$1`, *alertID, id); err != nil {
			return nil, err
		}
		data["alert_id"] = *alertID
		body += " from an alert"
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, id, actor, "created", body, data); err != nil {
		return nil, err
	}
	switch {
	case policy != nil:
		if err := s.escalateTo(ctx, tx, tenantID, cellID, id, number, in.Title, policy, 0, 0, now); err != nil {
			return nil, err
		}
	case owner != nil:
		if err := s.page(ctx, tx, tenantID, cellID, id, number, in.Title, []string{*owner}, "service owner"); err != nil {
			return nil, err
		}
	default:
		if err := s.addEvent(ctx, tx, tenantID, cellID, id, "system:ops", "page", "Nobody was paged: no escalation policy and no service owner", nil); err != nil {
			return nil, err
		}
	}
	payload := map[string]any{"incident_id": id, "number": number, "severity": in.Severity, "impact": in.Impact}
	if in.ServiceID != nil {
		payload["service_id"] = *in.ServiceID
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "incident.opened", id, "", payload); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "incident.opened", "incident:"+id, payload); err != nil {
		return nil, err
	}
	return s.GetIncident(ctx, tx, id)
}

// page notifies people in-product and records the page on the timeline.
func (s *Service) page(ctx context.Context, tx pgx.Tx, tenantID, cellID, incidentID string, number int, title string, users []string, why string) error {
	pageID := ids.New()
	for _, u := range users {
		if _, err := tx.Exec(ctx, `INSERT INTO notifications(id,tenant_id,cell_id,user_id,kind,title,body,link,event_id) VALUES ($1,$2,$3,$4,'incident_page',$5,$6,$7,$8)
			ON CONFLICT (user_id,event_id,kind) DO NOTHING`, ids.New(), tenantID, cellID, u, fmt.Sprintf("Paged: incident #%d %s", number, title),
			"You were paged as "+why+". Acknowledge to stop escalation.", "incidents/"+incidentID, pageID); err != nil {
			return err
		}
	}
	body := fmt.Sprintf("Paged %d person(s) as %s", len(users), why)
	if len(users) == 0 {
		body = "Nobody to page at " + why
	}
	return s.addEvent(ctx, tx, tenantID, cellID, incidentID, "system:ops", "page", body, map[string]any{"users": users, "page_id": pageID})
}

// escalateTo pages a level and schedules the next escalation check.
func (s *Service) escalateTo(ctx context.Context, tx pgx.Tx, tenantID, cellID, incidentID string, number int, title string, p *Policy, level, round int, now time.Time) error {
	users, err := s.resolveLevel(ctx, tx, p.Levels[level], now)
	if err != nil {
		return err
	}
	if err := s.page(ctx, tx, tenantID, cellID, incidentID, number, title, users, fmt.Sprintf("level %d of %s", level+1, p.Name)); err != nil {
		return err
	}
	next := now.Add(time.Duration(p.Levels[level].DelayMinutes) * time.Minute)
	_, err = tx.Exec(ctx, `UPDATE incidents SET escalation_level=$2, escalation_round=$3, next_escalation_at=$4 WHERE id=$1`, incidentID, level, round, next)
	return err
}

// Escalate advances an unacknowledged incident whose wait elapsed to its next level,
// repeating the policy up to its repeats, then stops and records exhaustion.
func (s *Service) Escalate(ctx context.Context, tx pgx.Tx, tenantID, cellID, incidentID string) (bool, error) {
	var number, level, round int
	var title string
	var pid *string
	err := tx.QueryRow(ctx, `SELECT number,title,escalation_policy_id::text,escalation_level,escalation_round FROM incidents
		WHERE id=$1 AND status='triggered' AND next_escalation_at <= $2 FOR UPDATE SKIP LOCKED`, incidentID, s.now()).Scan(&number, &title, &pid, &level, &round)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	stop := func(msg string) (bool, error) {
		if _, err := tx.Exec(ctx, `UPDATE incidents SET next_escalation_at=NULL WHERE id=$1`, incidentID); err != nil {
			return false, err
		}
		return true, s.addEvent(ctx, tx, tenantID, cellID, incidentID, "system:ops", "escalate", msg, nil)
	}
	if pid == nil {
		return stop("Escalation stopped: the escalation policy was removed")
	}
	p, err := s.GetPolicy(ctx, tx, *pid)
	if err != nil {
		return stop("Escalation stopped: the escalation policy was removed")
	}
	level++
	if level >= len(p.Levels) {
		if round >= p.Repeats {
			return stop("Escalation exhausted without acknowledgement")
		}
		level, round = 0, round+1
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, incidentID, "system:ops", "escalate",
		fmt.Sprintf("Not acknowledged in time; escalating to level %d (round %d)", level+1, round+1), map[string]any{"level": level, "round": round}); err != nil {
		return false, err
	}
	return true, s.escalateTo(ctx, tx, tenantID, cellID, incidentID, number, title, p, level, round, s.now())
}

const incidentCols = `i.id,i.number,i.title,i.severity,i.status,i.impact,i.service_id::text,sv.name,i.commander_id::text,i.escalation_policy_id::text,
	i.escalation_level,i.next_escalation_at,i.summary,i.created_by,i.started_at,i.acknowledged_at,i.mitigated_at,i.resolved_at,i.closed_at,i.evidence_id::text`

func scanIncident(row pgx.Row) (*Incident, error) {
	i := &Incident{}
	if err := row.Scan(&i.ID, &i.Number, &i.Title, &i.Severity, &i.Status, &i.Impact, &i.ServiceID, &i.Service, &i.CommanderID, &i.EscalationPolicyID,
		&i.EscalationLevel, &i.NextEscalationAt, &i.Summary, &i.CreatedBy, &i.StartedAt, &i.AcknowledgedAt, &i.MitigatedAt, &i.ResolvedAt,
		&i.ClosedAt, &i.EvidenceID); err != nil {
		return nil, err
	}
	if i.AcknowledgedAt != nil {
		v := int64(i.AcknowledgedAt.Sub(i.StartedAt).Seconds())
		i.TimeToAckSec = &v
	}
	if i.ResolvedAt != nil {
		v := int64(i.ResolvedAt.Sub(i.StartedAt).Seconds())
		i.TimeToResolveSec = &v
	}
	return i, nil
}

// GetIncident loads an incident.
func (s *Service) GetIncident(ctx context.Context, tx pgx.Tx, id string) (*Incident, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	i, err := scanIncident(tx.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents i LEFT JOIN ops_services sv ON sv.id=i.service_id WHERE i.id=$1`, id))
	return i, db.NotFound(err)
}

// IncidentFilter narrows Incidents.
type IncidentFilter struct {
	Before    string // id of the last entry of the previous page
	Open      bool
	ServiceID string
	Limit     int
}

// Incidents lists incidents, newest first.
func (s *Service) Incidents(ctx context.Context, tx pgx.Tx, f IncidentFilter) ([]Incident, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT `+incidentCols+` FROM incidents i LEFT JOIN ops_services sv ON sv.id=i.service_id
		WHERE (NOT $1 OR i.status IN ('triggered','acknowledged','mitigated')) AND ($2='' OR i.service_id::text=$2) AND ($4='' OR (i.started_at,i.id) < (SELECT started_at,id FROM incidents WHERE id=nullif($4,'')::uuid))
		ORDER BY i.started_at DESC, i.id DESC LIMIT $3`, f.Open, f.ServiceID, f.Limit, f.Before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Incident, error) { i, err := scanIncident(r); return *i, err })
}

// Timeline returns the incident's timeline in order.
func (s *Service) Timeline(ctx context.Context, tx pgx.Tx, id string) ([]TimelineEntry, error) {
	rows, err := tx.Query(ctx, `SELECT id,at,actor,kind,body,data FROM incident_events WHERE incident_id=$1 ORDER BY at, id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (TimelineEntry, error) {
		var t TimelineEntry
		return t, r.Scan(&t.ID, &t.At, &t.Actor, &t.Kind, &t.Body, &t.Data)
	})
}

var transitions = map[string][]string{
	"triggered":    {"acknowledged", "mitigated", "resolved"},
	"acknowledged": {"mitigated", "resolved"},
	"mitigated":    {"acknowledged", "resolved"},
	"resolved":     {"acknowledged"},
}

// SetStatus moves an incident through its lifecycle. Acknowledging stops escalation and makes
// the acknowledger commander when none is set; reopening a resolved incident clears resolved_at.
func (s *Service) SetStatus(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, id, to, note string) (*Incident, error) {
	inc, err := s.GetIncident(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if to == "closed" {
		return nil, bad("use close to close an incident")
	}
	if !slices.Contains(transitions[inc.Status], to) {
		return nil, conflict("cannot move an incident from %s to %s", inc.Status, to)
	}
	now := s.now()
	q := `UPDATE incidents SET status=$2, next_escalation_at=NULL,
		commander_id=CASE WHEN $2='acknowledged' THEN coalesce(commander_id,$4::uuid) ELSE commander_id END`
	switch to {
	case "acknowledged":
		q += `, acknowledged_at=coalesce(acknowledged_at,$3), resolved_at=NULL`
	case "mitigated":
		q += `, acknowledged_at=coalesce(acknowledged_at,$3), mitigated_at=coalesce(mitigated_at,$3)`
	case "resolved":
		q += `, acknowledged_at=coalesce(acknowledged_at,$3), mitigated_at=coalesce(mitigated_at,$3), resolved_at=$3`
	}
	var commander *string
	if ids.Valid(userID) {
		commander = &userID
	}
	if _, err := tx.Exec(ctx, q+` WHERE id=$1`, id, to, now, commander); err != nil {
		return nil, err
	}
	body := fmt.Sprintf("Status %s → %s", inc.Status, to)
	if note != "" {
		body += ": " + note
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, id, actor, "status", body, map[string]any{"from": inc.Status, "to": to}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "incident.status_changed", id, "", map[string]any{"incident_id": id, "from": inc.Status, "to": to}); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "incident."+to, "incident:"+id, map[string]any{"from": inc.Status, "note": note}); err != nil {
		return nil, err
	}
	return s.GetIncident(ctx, tx, id)
}

// Assign sets the incident commander.
func (s *Service) Assign(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, commanderID string) (*Incident, error) {
	inc, err := s.GetIncident(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if inc.Status == "closed" {
		return nil, conflict("incident is closed")
	}
	if err := checkMembers(ctx, tx, []string{commanderID}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE incidents SET commander_id=$2 WHERE id=$1`, id, commanderID); err != nil {
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, id, actor, "assign", "Commander assigned", map[string]any{"commander_id": commanderID}); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "incident.assigned", "incident:"+id, map[string]any{"commander_id": commanderID}); err != nil {
		return nil, err
	}
	return s.GetIncident(ctx, tx, id)
}

// Update edits title, severity, impact or summary of an incident that is not closed.
func (s *Service) Update(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, p IncidentPatch) (*Incident, error) {
	inc, err := s.GetIncident(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if inc.Status == "closed" {
		return nil, conflict("incident is closed")
	}
	var changes []string
	if p.Title != nil && strings.TrimSpace(*p.Title) != "" && *p.Title != inc.Title {
		inc.Title = strings.TrimSpace(*p.Title)
		changes = append(changes, "title")
	}
	if p.Severity != nil && *p.Severity != inc.Severity {
		if !validSev(*p.Severity) {
			return nil, bad("severity must be sev1-sev4")
		}
		changes = append(changes, fmt.Sprintf("severity %s → %s", inc.Severity, *p.Severity))
		inc.Severity = *p.Severity
	}
	if p.Impact != nil && *p.Impact != inc.Impact {
		if !validImpact(*p.Impact) {
			return nil, bad("impact must be outage, degraded or none")
		}
		changes = append(changes, fmt.Sprintf("impact %s → %s", inc.Impact, *p.Impact))
		inc.Impact = *p.Impact
	}
	if p.Summary != nil && *p.Summary != inc.Summary {
		inc.Summary = *p.Summary
		changes = append(changes, "summary")
	}
	if len(changes) == 0 {
		return inc, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE incidents SET title=$2,severity=$3,impact=$4,summary=$5 WHERE id=$1`, id, inc.Title, inc.Severity, inc.Impact, inc.Summary); err != nil {
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, id, actor, "updated", "Updated "+strings.Join(changes, ", "), nil); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "incident.updated", "incident:"+id, map[string]any{"changes": changes}); err != nil {
		return nil, err
	}
	return s.GetIncident(ctx, tx, id)
}

// AddNote appends a responder note to the timeline.
func (s *Service) AddNote(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, body string) (*TimelineEntry, error) {
	inc, err := s.GetIncident(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 8000 {
		return nil, bad("note must be 1-8000 characters")
	}
	if inc.Status == "closed" {
		return nil, conflict("incident is closed; its timeline is part of its evidence")
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, id, actor, "note", body, nil); err != nil {
		return nil, err
	}
	tl, err := s.Timeline(ctx, tx, id)
	if err != nil || len(tl) == 0 {
		return nil, err
	}
	return &tl[len(tl)-1], nil
}

// ---- change correlation and evidence-ranked hypotheses (CAP-OBS-009/013) ----

// Hypothesis is a candidate contributor with the evidence for and against it.
type Hypothesis struct {
	Kind       string   `json:"kind"` // change | upstream_incident | upstream_alert
	Ref        string   `json:"ref"`
	Title      string   `json:"title"`
	At         string   `json:"at"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence"`
	Against    []string `json:"against"`
}

// Correlation is the investigation aid for an incident. It ranks hypotheses; it never names
// a root cause.
type Correlation struct {
	IncidentID  string       `json:"incident_id"`
	Level       string       `json:"level"`
	From        time.Time    `json:"from"`
	To          time.Time    `json:"to"`
	Hypotheses  []Hypothesis `json:"hypotheses"`
	Unknowns    []string     `json:"unknowns"`
	Assumptions []string     `json:"assumptions"`
	ComputedAt  time.Time    `json:"computed_at"`
}

func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }

// Correlate looks back lookback (default 24h) from the incident start for changes to the
// incident service's entity or anything it depends on, incidents on upstream services, and
// alerts on upstream services. Confidence combines graph path confidence and recency.
func (s *Service) Correlate(ctx context.Context, tx pgx.Tx, id string, lookback time.Duration) (*Correlation, error) {
	inc, err := s.GetIncident(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if lookback <= 0 || lookback > 14*24*time.Hour {
		lookback = 24 * time.Hour
	}
	c := &Correlation{IncidentID: id, Level: "graph_derived", From: inc.StartedAt.Add(-lookback), To: inc.StartedAt.Add(15 * time.Minute),
		Hypotheses: []Hypothesis{}, Unknowns: []string{}, ComputedAt: s.now(),
		Assumptions: []string{
			"Changes are candidates only if they touched the service's entity or an entity it depends on (inventory depends_on paths), or share its connection.",
			"Confidence = graph path confidence × recency (linear decay over the lookback window); failed changes rank higher.",
			"Hypotheses are ranked evidence, not conclusions; confirm with the people and systems involved.",
		}}
	if inc.ServiceID == nil {
		c.Unknowns = append(c.Unknowns, "The incident has no service, so dependency-based correlation is not possible.")
		return c, nil
	}
	sv, err := s.GetService(ctx, tx, *inc.ServiceID)
	if err != nil {
		return nil, err
	}
	entityConf := map[string]float64{}
	var connID *string
	if sv.EntityID == nil {
		c.Unknowns = append(c.Unknowns, "Service "+sv.Name+" is not linked to an inventory entity; only declared service dependencies were used.")
	} else {
		_ = tx.QueryRow(ctx, `SELECT connection_id::text FROM entities WHERE id=$1`, *sv.EntityID).Scan(&connID)
		rows, err := tx.Query(ctx, `WITH RECURSIVE walk(id, depth, conf, path) AS (
			  SELECT $1::uuid, 0, 1.0::double precision, ARRAY[$1::uuid]
			  UNION ALL
			  SELECT r.dst_id, w.depth+1, w.conf*r.confidence, w.path || r.dst_id FROM walk w
			  JOIN relationships r ON r.src_id=w.id AND r.type='depends_on' AND r.valid_to IS NULL
			  WHERE w.depth < 6 AND NOT r.dst_id = ANY(w.path))
			SELECT id::text, max(conf) FROM walk GROUP BY id`, *sv.EntityID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var eid string
			var conf float64
			if err := rows.Scan(&eid, &conf); err != nil {
				rows.Close()
				return nil, err
			}
			entityConf[eid] = conf
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	up, err := s.upstream(ctx, tx, sv.ID)
	if err != nil {
		return nil, err
	}
	upIDs := make([]string, 0, len(up))
	for sid, conf := range up {
		upIDs = append(upIDs, sid)
		var eid *string
		_ = tx.QueryRow(ctx, `SELECT entity_id::text FROM ops_services WHERE id=$1`, sid).Scan(&eid)
		if eid != nil && conf > entityConf[*eid] {
			entityConf[*eid] = conf
		}
	}
	recency := func(at time.Time) float64 {
		d := inc.StartedAt.Sub(at)
		if d < 0 {
			d = 0
		}
		return 1 - 0.5*float64(d)/float64(lookback)
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.title, c.status, c.operation, c.target_entity_id::text, c.connection_id::text, c.updated_at, coalesce(c.risk_level,''), coalesce(e.name,'')
		FROM change_requests c LEFT JOIN entities e ON e.id=c.target_entity_id
		WHERE c.updated_at BETWEEN $1 AND $2 AND c.status NOT IN ('planning','policy_denied','awaiting_approval','approved','rejected','cancelled')
		ORDER BY c.updated_at DESC LIMIT 500`, c.From, c.To)
	if err != nil {
		return nil, err
	}
	unlinked := 0
	for rows.Next() {
		var cid, title, status, op, conn, risk, ename string
		var target *string
		var at time.Time
		if err := rows.Scan(&cid, &title, &status, &op, &target, &conn, &at, &risk, &ename); err != nil {
			rows.Close()
			return nil, err
		}
		h := Hypothesis{Kind: "change", Ref: "change:" + cid, Title: title, At: at.Format(time.RFC3339), Evidence: []string{}, Against: []string{}}
		base := 0.0
		switch {
		case target != nil && entityConf[*target] > 0:
			base = 0.9 * entityConf[*target]
			if sv.EntityID != nil && *target == *sv.EntityID {
				h.Evidence = append(h.Evidence, "Changed the service's own entity "+ename)
			} else {
				h.Evidence = append(h.Evidence, fmt.Sprintf("Changed %s, which the service depends on (path confidence %.2f)", ename, entityConf[*target]))
			}
		case connID != nil && conn == *connID:
			base = 0.3
			h.Evidence = append(h.Evidence, "Ran on the same connection as the service's entity")
			h.Against = append(h.Against, "Did not target the service or any entity it is known to depend on")
		default:
			unlinked++
			continue
		}
		h.Evidence = append(h.Evidence, fmt.Sprintf("Finished %s before the incident started (%s, outcome %s)", inc.StartedAt.Sub(at).Round(time.Minute), op, status))
		if at.After(inc.StartedAt) {
			h.Against = append(h.Against, "Finished after the incident started")
		}
		switch status {
		case "failed", "verification_failed", "partially_applied", "inconclusive":
			base += 0.1
			h.Evidence = append(h.Evidence, "Its verification did not pass")
		case "succeeded":
			h.Against = append(h.Against, "Its post-change verification passed")
		}
		if risk == "high" || risk == "critical" {
			h.Evidence = append(h.Evidence, "Assessed as "+risk+" risk before approval")
		}
		h.Confidence = round2(min(0.95, base*recency(at)))
		c.Hypotheses = append(c.Hypotheses, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if unlinked > 0 {
		c.Unknowns = append(c.Unknowns, fmt.Sprintf("%d other change(s) ran in the window with no known link to this service.", unlinked))
	}
	if len(upIDs) > 0 {
		rows, err := tx.Query(ctx, `SELECT i.id::text, i.number, i.title, i.service_id::text, sv.name, i.started_at FROM incidents i JOIN ops_services sv ON sv.id=i.service_id
			WHERE i.id<>$1 AND i.service_id::text = ANY($2) AND i.started_at BETWEEN $3 AND $4`, id, upIDs, c.From, c.To)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var iid, title, sid, sname string
			var num int
			var at time.Time
			if err := rows.Scan(&iid, &num, &title, &sid, &sname, &at); err != nil {
				rows.Close()
				return nil, err
			}
			h := Hypothesis{Kind: "upstream_incident", Ref: "incident:" + iid, Title: fmt.Sprintf("#%d %s", num, title), At: at.Format(time.RFC3339),
				Evidence: []string{fmt.Sprintf("%s is upstream of %s (confidence %.2f)", sname, sv.Name, up[sid])}, Against: []string{}}
			if at.After(inc.StartedAt) {
				h.Against = append(h.Against, "Started after this incident")
			}
			h.Confidence = round2(min(0.95, 0.8*up[sid]*recency(at)))
			c.Hypotheses = append(c.Hypotheses, h)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		rows, err = tx.Query(ctx, `SELECT a.id::text, a.title, a.severity, a.service_id::text, sv.name, a.first_at FROM alerts a JOIN ops_services sv ON sv.id=a.service_id
			WHERE a.service_id::text = ANY($1) AND a.first_at BETWEEN $2 AND $3 AND a.status<>'suppressed' AND a.incident_id IS DISTINCT FROM $4::uuid`, upIDs, c.From, c.To, id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var aid, title, sev, sid, sname string
			var at time.Time
			if err := rows.Scan(&aid, &title, &sev, &sid, &sname, &at); err != nil {
				rows.Close()
				return nil, err
			}
			c.Hypotheses = append(c.Hypotheses, Hypothesis{Kind: "upstream_alert", Ref: "alert:" + aid, Title: title, At: at.Format(time.RFC3339),
				Evidence: []string{fmt.Sprintf("%s alert on upstream service %s (confidence %.2f)", sev, sname, up[sid])}, Against: []string{},
				Confidence: round2(min(0.9, 0.5*up[sid]*recency(at)*(1+0.1*float64(sevRank[sev]))))})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(c.Hypotheses, func(i, j int) bool { return c.Hypotheses[i].Confidence > c.Hypotheses[j].Confidence })
	if len(c.Hypotheses) == 0 {
		c.Unknowns = append(c.Unknowns, "No change, upstream incident or upstream alert in the window; the cause may be external, load-related or unobserved.")
	}
	return c, nil
}

// ---- close with operational evidence (CAP-OBS-014) ----

// Close closes a resolved incident and stores its evidence bundle: incident, timeline,
// alerts, tasks, runbook executions, postmortem and correlation. Sev1/sev2 incidents need a
// published postmortem first.
func (s *Service) Close(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Incident, error) {
	inc, err := s.GetIncident(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if inc.Status != "resolved" {
		return nil, conflict("only a resolved incident can be closed (status is %s)", inc.Status)
	}
	pm, err := s.GetPostmortem(ctx, tx, id)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	if (inc.Severity == "sev1" || inc.Severity == "sev2") && (pm == nil || pm.Status != "published") {
		return nil, conflict("%s incidents need a published postmortem before closing", inc.Severity)
	}
	tl, err := s.Timeline(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	alerts, err := s.Alerts(ctx, tx, AlertFilter{IncidentID: id, Limit: 500})
	if err != nil {
		return nil, err
	}
	tasks, err := s.Tasks(ctx, tx, TaskFilter{IncidentID: id})
	if err != nil {
		return nil, err
	}
	runs, err := s.Executions(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	corr, err := s.Correlate(ctx, tx, id, 0)
	if err != nil {
		return nil, err
	}
	open := 0
	for _, t := range tasks {
		if t.Status == "open" || t.Status == "in_progress" {
			open++
		}
	}
	b := &evidence.Bundle{Subject: "incident:" + id, Kind: "incident_record", CreatedAt: s.now(), Summary: map[string]any{
		"number": inc.Number, "severity": inc.Severity, "impact": inc.Impact, "time_to_ack_seconds": inc.TimeToAckSec,
		"time_to_resolve_seconds": inc.TimeToResolveSec, "alerts": len(alerts), "timeline_entries": len(tl), "open_actions": open,
		"postmortem": pm != nil && pm.Status == "published", "hypotheses": len(corr.Hypotheses)}}
	parts := []struct {
		n string
		v any
	}{{"incident", inc}, {"timeline", tl}, {"alerts", alerts}, {"actions", tasks}, {"runbooks", runs}, {"postmortem", pm}, {"correlation", corr}}
	for _, p := range parts {
		it, err := evidence.NewItem(p.n, p.v)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, it)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE incidents SET status='closed', closed_at=$2, evidence_id=$3 WHERE id=$1`, id, s.now(), rec.ID); err != nil {
		return nil, err
	}
	if err := s.addEvent(ctx, tx, tenantID, cellID, id, actor, "status", "Status resolved → closed; evidence recorded", map[string]any{"evidence_id": rec.ID}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "incident.status_changed", id, "", map[string]any{"incident_id": id, "from": "resolved", "to": "closed"}); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "incident.closed", "incident:"+id, map[string]any{"evidence_id": rec.ID, "open_actions": open}); err != nil {
		return nil, err
	}
	return s.GetIncident(ctx, tx, id)
}
