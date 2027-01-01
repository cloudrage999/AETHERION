package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- time machine (CAP-NEX-021) ----

// Event is one dated fact on a timeline.
type Event struct {
	At      time.Time      `json:"at"`
	Kind    string         `json:"kind"` // entity_version | change | deployment | incident | decision | relationship
	Title   string         `json:"title"`
	Ref     string         `json:"ref"` // kind:id of the source record
	Status  string         `json:"status,omitempty"`
	Changes []FieldChange  `json:"changes,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
	Subject string         `json:"subject,omitempty"` // for incident reconstruction: which service or entity
}

// FieldChange is one changed field between two snapshots.
type FieldChange struct {
	Path   string `json:"path"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

func flatten(prefix string, v any, out map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 && prefix != "" {
			out[prefix] = x
		}
		for k, vv := range x {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flatten(p, vv, out)
		}
	default:
		out[prefix] = v
	}
}

// Diff lists the fields that differ between two JSON documents, by dotted path.
func Diff(before, after map[string]any) []FieldChange {
	a, b := map[string]any{}, map[string]any{}
	flatten("", before, a)
	flatten("", after, b)
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	out := []FieldChange{}
	for k := range keys {
		if !reflect.DeepEqual(a[k], b[k]) {
			out = append(out, FieldChange{Path: k, Before: a[k], After: b[k]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// volatile snapshot fields that change on every observation and say nothing about the thing.
var volatile = []string{"last_seen", "version", "state_hash"}

func clean(m map[string]any) map[string]any {
	for _, k := range volatile {
		delete(m, k)
	}
	return m
}

// Snapshot is an entity as it was at a moment.
type Snapshot struct {
	EntityID  string         `json:"entity_id"`
	At        time.Time      `json:"at"`
	Version   int            `json:"version"`
	ValidFrom time.Time      `json:"valid_from"`
	ValidTo   *time.Time     `json:"valid_to,omitempty"`
	Source    string         `json:"source"`
	State     map[string]any `json:"state"`
}

// SnapshotAt returns the recorded version of an entity that was valid at t.
func (s *Service) SnapshotAt(ctx context.Context, tx pgx.Tx, entityID string, t time.Time) (*Snapshot, error) {
	if !ids.Valid(entityID) {
		return nil, notFound("entity")
	}
	var sn Snapshot
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT version, valid_from, valid_to, source, snapshot FROM entity_history WHERE entity_id=$1 AND valid_from <= $2 AND (valid_to IS NULL OR valid_to > $2) ORDER BY version DESC LIMIT 1`,
		entityID, t).Scan(&sn.Version, &sn.ValidFrom, &sn.ValidTo, &sn.Source, &raw)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, fmt.Sprintf("no recorded version of this entity at %s", t.Format(time.RFC3339))}
	}
	if err != nil {
		return nil, err
	}
	sn.EntityID, sn.At = entityID, t
	_ = json.Unmarshal(raw, &sn.State)
	sn.State = clean(sn.State)
	return &sn, nil
}

// Comparison is an entity at two moments and what changed in between.
type Comparison struct {
	Before  *Snapshot     `json:"before"`
	After   *Snapshot     `json:"after"`
	Changes []FieldChange `json:"changes"`
	Between []Event       `json:"events_between"`
}

// Compare returns the entity at two times, the field-level difference and the changes and
// relationship events recorded in between.
func (s *Service) Compare(ctx context.Context, tx pgx.Tx, entityID string, t1, t2 time.Time) (*Comparison, error) {
	if !t1.Before(t2) {
		return nil, bad("the first time must be before the second")
	}
	a, err := s.SnapshotAt(ctx, tx, entityID, t1)
	if err != nil {
		return nil, err
	}
	b, err := s.SnapshotAt(ctx, tx, entityID, t2)
	if err != nil {
		return nil, err
	}
	ev, err := s.Timeline(ctx, tx, "entity", entityID, t1, t2)
	if err != nil {
		return nil, err
	}
	return &Comparison{Before: a, After: b, Changes: Diff(a.State, b.State), Between: ev}, nil
}

// Timeline merges what was recorded about an entity or a service between from and to, newest first.
func (s *Service) Timeline(ctx context.Context, tx pgx.Tx, kind, id string, from, to time.Time) ([]Event, error) {
	if !ids.Valid(id) {
		return nil, bad("a valid id is required")
	}
	if _, ok := title(ctx, tx, kind, id); !ok || (kind != "entity" && kind != "service") {
		if kind != "entity" && kind != "service" {
			return nil, bad("kind must be entity or service")
		}
		return nil, notFound(kind)
	}
	out := []Event{}
	var err error
	if kind == "service" {
		if out, err = s.serviceEvents(ctx, tx, id, from, to, ""); err != nil {
			return nil, err
		}
		var ent *string
		_ = tx.QueryRow(ctx, `SELECT entity_id::text FROM ops_services WHERE id=$1`, id).Scan(&ent)
		if ent != nil {
			ev, err := s.entityEvents(ctx, tx, *ent, from, to, "")
			if err != nil {
				return nil, err
			}
			out = append(out, ev...)
		}
	} else if out, err = s.entityEvents(ctx, tx, id, from, to, ""); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.number, d.title, d.status, coalesce(d.decided_at, d.created_at) FROM mem_decisions d JOIN mem_links l ON l.from_kind='decision' AND l.from_id=d.id
		WHERE l.to_kind=$1 AND l.to_id=$2 AND coalesce(d.decided_at, d.created_at) BETWEEN $3 AND $4`, kind, id, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e Event
		var did string
		var n int
		if err := rows.Scan(&did, &n, &e.Title, &e.Status, &e.At); err != nil {
			rows.Close()
			return nil, err
		}
		e.Kind, e.Ref, e.Title = "decision", "decision:"+did, fmt.Sprintf("ADR-%d: %s", n, e.Title)
		out = append(out, e)
	}
	rows.Close()
	sortEvents(out)
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out, rows.Err()
}

func sortEvents(ev []Event) {
	slices.SortStableFunc(ev, func(a, b Event) int { return b.At.Compare(a.At) })
}

func (s *Service) entityEvents(ctx context.Context, tx pgx.Tx, id string, from, to time.Time, subject string) ([]Event, error) {
	out := []Event{}
	// Versions: include the one before the window so the first change in it has a baseline.
	rows, err := tx.Query(ctx, `SELECT version, valid_from, source, snapshot FROM entity_history WHERE entity_id=$1 AND valid_from <= $3
		AND (valid_from >= $2 OR version = (SELECT max(version) FROM entity_history WHERE entity_id=$1 AND valid_from < $2)) ORDER BY version`, id, from, to)
	if err != nil {
		return nil, err
	}
	var prev map[string]any
	for rows.Next() {
		var v int
		var at time.Time
		var src string
		var raw []byte
		if err := rows.Scan(&v, &at, &src, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var cur map[string]any
		_ = json.Unmarshal(raw, &cur)
		cur = clean(cur)
		if !at.Before(from) {
			e := Event{At: at, Kind: "entity_version", Title: fmt.Sprintf("version %d recorded by %s", v, src), Ref: "entity:" + id, Subject: subject}
			if prev != nil {
				e.Changes = Diff(prev, cur)
			} else if v == 1 {
				e.Title = "first observed by " + src
			}
			out = append(out, e)
		}
		prev = cur
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text, created_at, title, status, operation, coalesce(outcome,'') FROM change_requests WHERE target_entity_id=$1 AND created_at BETWEEN $2 AND $3`, id, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e Event
		var cid, op, outcome string
		if err := rows.Scan(&cid, &e.At, &e.Title, &e.Status, &op, &outcome); err != nil {
			rows.Close()
			return nil, err
		}
		e.Kind, e.Ref, e.Subject, e.Data = "change", "change:"+cid, subject, map[string]any{"operation": op, "outcome": outcome}
		out = append(out, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT r.type, r.valid_from, r.valid_to, CASE WHEN r.src_id=$1 THEN d.name ELSE s.name END, r.src_id=$1 FROM relationships r
		JOIN entities s ON s.id=r.src_id JOIN entities d ON d.id=r.dst_id WHERE (r.src_id=$1 OR r.dst_id=$1) AND (r.valid_from BETWEEN $2 AND $3 OR r.valid_to BETWEEN $2 AND $3)`, id, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var typ, other string
		var vf time.Time
		var vt *time.Time
		var outward bool
		if err := rows.Scan(&typ, &vf, &vt, &other, &outward); err != nil {
			rows.Close()
			return nil, err
		}
		dir := typ + " " + other
		if !outward {
			dir = other + " " + typ + " this"
		}
		if !vf.Before(from) && !vf.After(to) {
			out = append(out, Event{At: vf, Kind: "relationship", Title: "appeared: " + dir, Ref: "entity:" + id, Subject: subject})
		}
		if vt != nil && !vt.Before(from) && !vt.After(to) {
			out = append(out, Event{At: *vt, Kind: "relationship", Title: "gone: " + dir, Ref: "entity:" + id, Subject: subject})
		}
	}
	rows.Close()
	return out, rows.Err()
}

func (s *Service) serviceEvents(ctx context.Context, tx pgx.Tx, id string, from, to time.Time, subject string) ([]Event, error) {
	out := []Event{}
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.created_at, r.version, d.stage, d.status, d.strategy, d.finished_at FROM dl_deployments d JOIN dl_releases r ON r.id=d.release_id
		WHERE d.service_id=$1 AND d.created_at BETWEEN $2 AND $3`, id, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e Event
		var did, ver, stage, strat string
		var fin *time.Time
		if err := rows.Scan(&did, &e.At, &ver, &stage, &e.Status, &strat, &fin); err != nil {
			rows.Close()
			return nil, err
		}
		e.Kind, e.Ref, e.Subject = "deployment", "deployment:"+did, subject
		e.Title = fmt.Sprintf("deploy %s to %s (%s)", ver, stage, strat)
		e.Data = map[string]any{"version": ver, "stage": stage}
		if fin != nil {
			e.Data["finished_at"] = fin
		}
		out = append(out, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text, started_at, number, title, severity, status FROM incidents WHERE service_id=$1 AND started_at BETWEEN $2 AND $3`, id, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e Event
		var iid, sev string
		var n int
		if err := rows.Scan(&iid, &e.At, &n, &e.Title, &sev, &e.Status); err != nil {
			rows.Close()
			return nil, err
		}
		e.Kind, e.Ref, e.Subject = "incident", "incident:"+iid, subject
		e.Title = fmt.Sprintf("INC-%d %s: %s", n, sev, e.Title)
		out = append(out, e)
	}
	rows.Close()
	return out, rows.Err()
}

// ---- incident reconstruction (CAP-NEX-022) ----

// Candidate is a recorded change that happened shortly before an incident.
type Candidate struct {
	Event
	MinutesBefore int    `json:"minutes_before"`
	Scope         string `json:"scope"` // service | dependency | entity
	Reason        string `json:"reason"`
}

// Reconstruction is an incident rebuilt from recorded facts.
type Reconstruction struct {
	IncidentID     string      `json:"incident_id"`
	Title          string      `json:"title"`
	StartedAt      time.Time   `json:"started_at"`
	ResolvedAt     *time.Time  `json:"resolved_at,omitempty"`
	Window         [2]string   `json:"window"`
	Timeline       []Event     `json:"timeline"`
	Candidates     []Candidate `json:"candidate_causes"`
	Counterfactual []string    `json:"counterfactuals"`
	Limitations    []string    `json:"limitations"`
}

// Reconstruct rebuilds an incident: its own events, deployments and changes of the service, its
// dependencies and their entities from 24 hours before it started until it was resolved, and the
// changes in the 2 hours before the start ranked as candidate causes. Counterfactual statements
// are made only when a rollback is recorded and mitigation followed it.
func (s *Service) Reconstruct(ctx context.Context, tx pgx.Tx, incidentID string) (*Reconstruction, error) {
	if !ids.Valid(incidentID) {
		return nil, notFound("incident")
	}
	r := &Reconstruction{IncidentID: incidentID, Timeline: []Event{}, Candidates: []Candidate{}, Counterfactual: []string{},
		Limitations: []string{"only changes recorded in AETHERION are considered; changes made outside it are invisible", "a change shortly before an incident is a candidate, not a proven cause"}}
	var svc *string
	var num int
	var mitigated *time.Time
	if err := tx.QueryRow(ctx, `SELECT number, title, started_at, resolved_at, mitigated_at, service_id::text FROM incidents WHERE id=$1`, incidentID).Scan(&num, &r.Title, &r.StartedAt, &r.ResolvedAt, &mitigated, &svc); err == pgx.ErrNoRows {
		return nil, notFound("incident")
	} else if err != nil {
		return nil, err
	}
	r.Title = fmt.Sprintf("INC-%d: %s", num, r.Title)
	from := r.StartedAt.Add(-24 * time.Hour)
	to := s.now()
	if r.ResolvedAt != nil {
		to = *r.ResolvedAt
	}
	r.Window = [2]string{from.Format(time.RFC3339), to.Format(time.RFC3339)}
	rows, err := tx.Query(ctx, `SELECT at, kind, body, actor FROM incident_events WHERE incident_id=$1 ORDER BY at`, incidentID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e Event
		var actor string
		if err := rows.Scan(&e.At, &e.Status, &e.Title, &actor); err != nil {
			rows.Close()
			return nil, err
		}
		if e.Title == "" {
			e.Title = e.Status
		}
		e.Kind, e.Ref, e.Subject, e.Data = "incident_event", "incident:"+incidentID, "incident", map[string]any{"actor": actor}
		r.Timeline = append(r.Timeline, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if svc == nil {
		r.Limitations = append(r.Limitations, "the incident has no service, so no deployments or changes could be related to it")
		sortEvents(r.Timeline)
		return r, nil
	}
	type subj struct {
		id, name, scope string
		entity          *string
	}
	var subjects []subj
	rows, err = tx.Query(ctx, `SELECT id::text, name, 'service', entity_id::text FROM ops_services WHERE id=$1
		UNION ALL SELECT s.id::text, s.name, 'dependency', s.entity_id::text FROM ops_service_deps d JOIN ops_services s ON s.id=d.depends_on_id WHERE d.service_id=$1`, *svc)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var x subj
		if err := rows.Scan(&x.id, &x.name, &x.scope, &x.entity); err != nil {
			rows.Close()
			return nil, err
		}
		subjects = append(subjects, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, x := range subjects {
		ev, err := s.serviceEvents(ctx, tx, x.id, from, to, x.name)
		if err != nil {
			return nil, err
		}
		if x.entity != nil {
			ee, err := s.entityEvents(ctx, tx, *x.entity, from, to, x.name)
			if err != nil {
				return nil, err
			}
			ev = append(ev, ee...)
		}
		for _, e := range ev {
			if e.Ref == "incident:"+incidentID {
				continue
			}
			r.Timeline = append(r.Timeline, e)
			if e.Kind == "incident" || e.At.After(r.StartedAt) || r.StartedAt.Sub(e.At) > 2*time.Hour {
				continue
			}
			if e.Kind == "entity_version" && len(e.Changes) == 0 {
				continue
			}
			c := Candidate{Event: e, MinutesBefore: int(r.StartedAt.Sub(e.At).Minutes()), Scope: x.scope}
			if e.Kind == "entity_version" || e.Kind == "change" || e.Kind == "relationship" {
				c.Scope = "entity"
			}
			c.Reason = fmt.Sprintf("%s on %s %d minutes before the incident started", e.Kind, x.name, c.MinutesBefore)
			if e.Status == "failed" || e.Status == "rolled_back" {
				c.Reason += "; it did not succeed"
			}
			r.Candidates = append(r.Candidates, c)
		}
	}
	// Rank: own service first, then closeness in time.
	rank := map[string]int{"service": 0, "entity": 1, "dependency": 2}
	slices.SortStableFunc(r.Candidates, func(a, b Candidate) int {
		if rank[a.Scope] != rank[b.Scope] {
			return rank[a.Scope] - rank[b.Scope]
		}
		return a.MinutesBefore - b.MinutesBefore
	})
	if mitigated != nil {
		for _, c := range r.Candidates {
			if c.Kind != "deployment" {
				continue
			}
			var rb time.Time
			if err := tx.QueryRow(ctx, `SELECT coalesce(finished_at, created_at) FROM dl_deployments WHERE (rollback_of=$1 OR (id=$1 AND status='rolled_back'))
				ORDER BY rollback_of IS NULL, created_at LIMIT 1`, strings.TrimPrefix(c.Ref, "deployment:")).Scan(&rb); err != nil {
				continue
			}
			if !rb.After(*mitigated) && mitigated.Sub(rb) <= 30*time.Minute && rb.After(r.StartedAt) {
				r.Counterfactual = append(r.Counterfactual, fmt.Sprintf("mitigation came %[2]d minutes after %[1]s was rolled back, which supports it as a cause: without that deployment the incident would likely have been shorter or not happened (an inference from timing, not proof)",
					c.Title, int(mitigated.Sub(rb).Minutes())))
			}
		}
	}
	if len(r.Counterfactual) == 0 {
		r.Limitations = append(r.Limitations, "no counterfactual is offered: no recorded rollback was followed by mitigation")
	}
	sortEvents(r.Timeline)
	return r, nil
}
