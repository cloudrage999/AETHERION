package ops

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- on-call schedules (CAP-OBS-008) ----

// Schedule is a rotation of participants handing off every RotationHours from HandoffAt.
type Schedule struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	RotationHours int        `json:"rotation_hours"`
	HandoffAt     time.Time  `json:"handoff_at"`
	Participants  []string   `json:"participants"`
	Overrides     []Override `json:"overrides"`
	OnCall        *OnCall    `json:"on_call,omitempty"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
}

// ScheduleInput creates a schedule.
type ScheduleInput struct {
	Name          string     `json:"name"`
	RotationHours int        `json:"rotation_hours"`
	HandoffAt     *time.Time `json:"handoff_at"`
	Participants  []string   `json:"participants"`
}

// Override puts a person on call for a window, replacing the rotation.
type Override struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	StartsAt  time.Time `json:"starts_at"`
	EndsAt    time.Time `json:"ends_at"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
}

// OverrideInput creates an override.
type OverrideInput struct {
	UserID   string    `json:"user_id"`
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
	Reason   string    `json:"reason"`
}

// OnCall is who is on call at an instant and why.
type OnCall struct {
	ScheduleID string    `json:"schedule_id"`
	Schedule   string    `json:"schedule"`
	UserID     string    `json:"user_id"`
	Source     string    `json:"source"` // rotation | override
	Until      time.Time `json:"until"`
}

// Shift is a contiguous on-call window for one person.
type Shift struct {
	UserID string    `json:"user_id"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	Source string    `json:"source"`
}

func checkMembers(ctx context.Context, tx pgx.Tx, users []string) error {
	for _, u := range users {
		var ok bool
		if !ids.Valid(u) {
			return bad("%q is not a valid user id", u)
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM memberships m JOIN users x ON x.id=m.user_id WHERE m.user_id=$1 AND x.kind='human' AND NOT x.disabled)`, u).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return bad("user %s is not an active human member of the organization", u)
		}
	}
	return nil
}

// CreateSchedule creates a rotation.
func (s *Service) CreateSchedule(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ScheduleInput) (*Schedule, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if in.RotationHours < 1 || in.RotationHours > 2016 {
		return nil, bad("rotation_hours must be 1-2016 (12 weeks)")
	}
	var parts []string
	for _, p := range in.Participants {
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 || len(parts) > 100 {
		return nil, bad("participants must list 1-100 people")
	}
	if err := checkMembers(ctx, tx, parts); err != nil {
		return nil, err
	}
	anchor := s.now().Truncate(time.Hour)
	if in.HandoffAt != nil {
		anchor = in.HandoffAt.UTC()
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO oncall_schedules(id,tenant_id,cell_id,name,rotation_hours,handoff_at,participants,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, in.Name, in.RotationHours, anchor, parts, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a schedule named %s already exists", in.Name)
		}
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "oncall_schedule.created", "oncall_schedule:"+id, map[string]any{"name": in.Name, "participants": len(parts)}); err != nil {
		return nil, err
	}
	return s.GetSchedule(ctx, tx, id)
}

// GetSchedule loads a schedule with upcoming overrides and who is on call now.
func (s *Service) GetSchedule(ctx context.Context, tx pgx.Tx, id string) (*Schedule, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	sc := &Schedule{Overrides: []Override{}}
	if err := tx.QueryRow(ctx, `SELECT id,name,rotation_hours,handoff_at,participants::text[],created_by,created_at FROM oncall_schedules WHERE id=$1`, id).
		Scan(&sc.ID, &sc.Name, &sc.RotationHours, &sc.HandoffAt, &sc.Participants, &sc.CreatedBy, &sc.CreatedAt); err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT id,user_id::text,starts_at,ends_at,reason,created_by FROM oncall_overrides WHERE schedule_id=$1 AND ends_at > $2 ORDER BY starts_at`, id, s.now())
	if err != nil {
		return nil, err
	}
	sc.Overrides, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Override, error) {
		var o Override
		return o, r.Scan(&o.ID, &o.UserID, &o.StartsAt, &o.EndsAt, &o.Reason, &o.CreatedBy)
	})
	if err != nil {
		return nil, err
	}
	if sc.Overrides == nil {
		sc.Overrides = []Override{}
	}
	oc := whoAt(sc, s.now())
	sc.OnCall = &oc
	return sc, nil
}

// Schedules lists schedules with who is on call now.
func (s *Service) Schedules(ctx context.Context, tx pgx.Tx) ([]Schedule, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM oncall_schedules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	idsList, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Schedule{}
	for _, id := range idsList {
		sc, err := s.GetSchedule(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, nil
}

// AddOverride records a coverage override (at most 31 days).
func (s *Service) AddOverride(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, scheduleID string, in OverrideInput) (*Schedule, error) {
	if _, err := s.GetSchedule(ctx, tx, scheduleID); err != nil {
		return nil, err
	}
	if !in.EndsAt.After(in.StartsAt) || in.EndsAt.Sub(in.StartsAt) > 31*24*time.Hour {
		return nil, bad("override must end after it starts and last at most 31 days")
	}
	if !in.EndsAt.After(s.now()) {
		return nil, bad("override is entirely in the past")
	}
	if err := checkMembers(ctx, tx, []string{in.UserID}); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO oncall_overrides(id,tenant_id,cell_id,schedule_id,user_id,starts_at,ends_at,reason,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, scheduleID, in.UserID, in.StartsAt.UTC(), in.EndsAt.UTC(), in.Reason, actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "oncall_override.created", "oncall_schedule:"+scheduleID,
		map[string]any{"user_id": in.UserID, "starts_at": in.StartsAt, "ends_at": in.EndsAt}); err != nil {
		return nil, err
	}
	return s.GetSchedule(ctx, tx, scheduleID)
}

// rotationSlot returns the rotation index and slot boundaries covering t. Times before the
// anchor rotate backwards consistently (floor division).
func rotationSlot(anchor, t time.Time, hours, n int) (idx int, start, end time.Time) {
	period := time.Duration(hours) * time.Hour
	d := t.Sub(anchor)
	k := int64(d / period)
	if d < 0 && d%period != 0 {
		k--
	}
	start = anchor.Add(time.Duration(k) * period)
	idx = int(((k % int64(n)) + int64(n)) % int64(n))
	return idx, start, start.Add(period)
}

// whoAt resolves who is on call at t: the most recently created covering override wins over
// the rotation. Until is the next instant the answer can change.
func whoAt(sc *Schedule, t time.Time) OnCall {
	idx, _, end := rotationSlot(sc.HandoffAt, t, sc.RotationHours, len(sc.Participants))
	oc := OnCall{ScheduleID: sc.ID, Schedule: sc.Name, UserID: sc.Participants[idx], Source: "rotation", Until: end}
	var best *Override
	for i := range sc.Overrides {
		if o := &sc.Overrides[i]; !t.Before(o.StartsAt) && t.Before(o.EndsAt) {
			best = o // overrides are ordered by start; later ones layer on top
		}
	}
	if best != nil {
		oc.UserID, oc.Source, oc.Until = best.UserID, "override", best.EndsAt
	}
	for _, o := range sc.Overrides {
		if o.StartsAt.After(t) && o.StartsAt.Before(oc.Until) {
			oc.Until = o.StartsAt
		}
	}
	return oc
}

// Shifts lists the effective on-call shifts in [from, to), merging adjacent windows held by
// the same person. At most 500 shifts are returned.
func (s *Service) Shifts(ctx context.Context, tx pgx.Tx, id string, from, to time.Time) ([]Shift, error) {
	sc, err := s.GetSchedule(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if !to.After(from) || to.Sub(from) > 92*24*time.Hour {
		return nil, bad("window must be positive and at most 92 days")
	}
	rows, err := tx.Query(ctx, `SELECT id,user_id::text,starts_at,ends_at,reason,created_by FROM oncall_overrides WHERE schedule_id=$1 AND ends_at > $2 AND starts_at < $3 ORDER BY starts_at`, id, from, to)
	if err != nil {
		return nil, err
	}
	sc.Overrides, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Override, error) {
		var o Override
		return o, r.Scan(&o.ID, &o.UserID, &o.StartsAt, &o.EndsAt, &o.Reason, &o.CreatedBy)
	})
	if err != nil {
		return nil, err
	}
	out := []Shift{}
	for t := from; t.Before(to) && len(out) < 500; {
		oc := whoAt(sc, t)
		end := oc.Until
		if end.After(to) {
			end = to
		}
		if n := len(out); n > 0 && out[n-1].UserID == oc.UserID && out[n-1].Source == oc.Source {
			out[n-1].End = end
		} else {
			out = append(out, Shift{UserID: oc.UserID, Start: t, End: end, Source: oc.Source})
		}
		t = end
	}
	return out, nil
}

// OnCallNow lists who is on call now on every schedule.
func (s *Service) OnCallNow(ctx context.Context, tx pgx.Tx) ([]OnCall, error) {
	scs, err := s.Schedules(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := []OnCall{}
	for _, sc := range scs {
		out = append(out, *sc.OnCall)
	}
	return out, nil
}

// ---- escalation policies ----

// Target is who a level pages: everyone on call on a schedule, or a named user.
type Target struct {
	Kind string `json:"kind"` // schedule | user
	ID   string `json:"id"`
}

// Level is one escalation step: page Targets, then wait DelayMinutes for an acknowledgement.
type Level struct {
	DelayMinutes int      `json:"delay_minutes"`
	Targets      []Target `json:"targets"`
}

// Policy is an ordered list of escalation levels, optionally repeated.
type Policy struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Levels    []Level   `json:"levels"`
	Repeats   int       `json:"repeats"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// PolicyInput creates an escalation policy.
type PolicyInput struct {
	Name    string  `json:"name"`
	Levels  []Level `json:"levels"`
	Repeats int     `json:"repeats"`
}

// CreatePolicy validates and stores an escalation policy.
func (s *Service) CreatePolicy(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in PolicyInput) (*Policy, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if len(in.Levels) < 1 || len(in.Levels) > 10 {
		return nil, bad("a policy needs 1-10 levels")
	}
	if in.Repeats < 0 || in.Repeats > 5 {
		return nil, bad("repeats must be 0-5")
	}
	for i, l := range in.Levels {
		if l.DelayMinutes < 1 || l.DelayMinutes > 1440 {
			return nil, bad("level %d: delay_minutes must be 1-1440", i+1)
		}
		if len(l.Targets) == 0 {
			return nil, bad("level %d: at least one target is required", i+1)
		}
		for _, t := range l.Targets {
			switch t.Kind {
			case "schedule":
				if _, err := s.GetSchedule(ctx, tx, t.ID); err != nil {
					return nil, bad("level %d: schedule %s not found", i+1, t.ID)
				}
			case "user":
				if err := checkMembers(ctx, tx, []string{t.ID}); err != nil {
					return nil, bad("level %d: %s", i+1, err.Error())
				}
			default:
				return nil, bad("level %d: target kind must be schedule or user", i+1)
			}
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO escalation_policies(id,tenant_id,cell_id,name,levels,repeats,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, in.Name, in.Levels, in.Repeats, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("an escalation policy named %s already exists", in.Name)
		}
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "escalation_policy.created", "escalation_policy:"+id, map[string]any{"name": in.Name, "levels": len(in.Levels)}); err != nil {
		return nil, err
	}
	return s.GetPolicy(ctx, tx, id)
}

// GetPolicy loads an escalation policy.
func (s *Service) GetPolicy(ctx context.Context, tx pgx.Tx, id string) (*Policy, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	p := &Policy{}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT id,name,levels,repeats,created_by,created_at FROM escalation_policies WHERE id=$1`, id).
		Scan(&p.ID, &p.Name, &raw, &p.Repeats, &p.CreatedBy, &p.CreatedAt); err != nil {
		return nil, db.NotFound(err)
	}
	return p, json.Unmarshal(raw, &p.Levels)
}

// Policies lists escalation policies.
func (s *Service) Policies(ctx context.Context, tx pgx.Tx) ([]Policy, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM escalation_policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Policy{}
	for _, id := range list {
		p, err := s.GetPolicy(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, nil
}

// resolveLevel returns the distinct people a level pages at t.
func (s *Service) resolveLevel(ctx context.Context, tx pgx.Tx, l Level, t time.Time) ([]string, error) {
	var users []string
	for _, tg := range l.Targets {
		u := tg.ID
		if tg.Kind == "schedule" {
			sc, err := s.GetSchedule(ctx, tx, tg.ID)
			if err != nil {
				continue // a deleted schedule pages nobody; the timeline says so
			}
			u = whoAt(sc, t).UserID
		}
		if !slices.Contains(users, u) {
			users = append(users, u)
		}
	}
	sort.Strings(users)
	return users, nil
}

// FirstResponders returns who the first level of a service's escalation policy pages right now
// (CAP-PRJ-003). It is empty when the service has no policy.
func (s *Service) FirstResponders(ctx context.Context, tx pgx.Tx, sv *OpsService) ([]string, error) {
	if sv.EscalationPolicyID == nil {
		return []string{}, nil
	}
	p, err := s.GetPolicy(ctx, tx, *sv.EscalationPolicyID)
	if err != nil {
		if err == db.ErrNotFound {
			return []string{}, nil
		}
		return nil, err
	}
	if len(p.Levels) == 0 {
		return []string{}, nil
	}
	return s.resolveLevel(ctx, tx, p.Levels[0], s.now())
}
