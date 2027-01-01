package change

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // windows name time zones; the release images carry no zone files

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Maintenance windows say when approved changes may start. An environment with a weekly window is
// changed only inside one; a window for one occasion adds to the weekly ones. An approved change
// waits for the next opening. Nothing that was approved is taken on trust then: policy is evaluated
// again, and the worker compares the plan with the target as it is at that moment.

// Window is a period in which changes may start.
type Window struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Environments []string   `json:"environments"`
	Kind         string     `json:"kind"`                 // weekly | once
	Days         []int      `json:"days,omitempty"`       // weekly: 0 is Sunday
	StartTime    string     `json:"start_time,omitempty"` // weekly: HH:MM in the time zone
	Timezone     string     `json:"timezone"`
	StartsAt     *time.Time `json:"starts_at,omitempty"` // once
	Minutes      int        `json:"minutes"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	EndedBy      *string    `json:"ended_by,omitempty"`
	EndReason    *string    `json:"end_reason,omitempty"`
	State        string     `json:"state"` // open | waiting | over | ended
	// The opening that is running or comes next.
	OpensAt  *time.Time `json:"opens_at,omitempty"`
	ClosesAt *time.Time `json:"closes_at,omitempty"`
}

// WindowInput declares a window.
type WindowInput struct {
	Name         string     `json:"name"`
	Environments []string   `json:"environments"`
	Kind         string     `json:"kind"`
	Days         []int      `json:"days"`
	StartTime    string     `json:"start_time"`
	Timezone     string     `json:"timezone"`
	StartsAt     *time.Time `json:"starts_at"`
	Minutes      int        `json:"minutes"`
}

var clockRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// opening returns the opening that runs at now or comes next; ok is false when there is none.
func (w *Window) opening(now time.Time) (from, to time.Time, ok bool) {
	length := time.Duration(w.Minutes) * time.Minute
	if w.Kind == "once" {
		if w.StartsAt == nil {
			return
		}
		from, to = *w.StartsAt, w.StartsAt.Add(length)
		return from, to, now.Before(to)
	}
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		return
	}
	at, err := time.Parse("15:04", w.StartTime)
	if err != nil {
		return
	}
	y, m, d := now.In(loc).Date()
	for i := -1; i <= 8; i++ { // from yesterday: its window may run past midnight
		// time.Date moves a time that a clock change skips forward, so a window is never lost.
		from = time.Date(y, m, d+i, at.Hour(), at.Minute(), 0, 0, loc)
		to = from.Add(length)
		if slices.Contains(w.Days, int(time.Date(y, m, d+i, 12, 0, 0, 0, loc).Weekday())) && now.Before(to) {
			return from, to, true
		}
	}
	return time.Time{}, time.Time{}, false
}

func (w *Window) fill(now time.Time) {
	from, to, ok := w.opening(now)
	switch {
	case w.EndedAt != nil:
		w.State = "ended"
	case !ok:
		w.State = "over"
	default:
		w.State = "waiting"
		if !now.Before(from) {
			w.State = "open"
		}
		w.OpensAt, w.ClosesAt = &from, &to
	}
}

const windowCols = `id,name,environments,kind,days,start_time,timezone,starts_at,minutes,created_by,created_at,ended_at,ended_by,end_reason`

func scanWindow(r pgx.Row) (Window, error) {
	var w Window
	err := r.Scan(&w.ID, &w.Name, &w.Environments, &w.Kind, &w.Days, &w.StartTime, &w.Timezone, &w.StartsAt, &w.Minutes, &w.CreatedBy, &w.CreatedAt, &w.EndedAt, &w.EndedBy, &w.EndReason)
	w.fill(time.Now())
	return w, err
}

func collectWindows(rows pgx.Rows, err error) ([]Window, error) {
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Window, error) { return scanWindow(r) })
}

// Windows lists the windows in force first, then the most recent past ones.
func (s *Service) Windows(ctx context.Context, tx pgx.Tx) ([]Window, error) {
	out, err := collectWindows(tx.Query(ctx, `SELECT `+windowCols+` FROM maintenance_windows ORDER BY (ended_at IS NULL) DESC, created_at DESC LIMIT 200`))
	slices.SortStableFunc(out, func(a, b Window) int {
		switch {
		case a.OpensAt != nil && b.OpensAt != nil:
			return a.OpensAt.Compare(*b.OpensAt)
		case a.OpensAt != nil:
			return -1
		case b.OpensAt != nil:
			return 1
		}
		return 0
	})
	return out, err
}

// maxWindows bounds how many windows an organization has in force.
const maxWindows = 100

// CreateWindow declares a window.
func (s *Service) CreateWindow(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in WindowInput) (*Window, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 120 {
		return nil, &ErrInvalid{"a window needs a name of up to 120 characters"}
	}
	slices.Sort(in.Environments)
	in.Environments = slices.Compact(in.Environments)
	if len(in.Environments) == 0 {
		return nil, &ErrInvalid{"name the environments the window is for"}
	}
	for _, e := range in.Environments {
		if !environments[e] {
			return nil, &ErrInvalid{"unknown environment " + e}
		}
	}
	if in.Minutes < 15 || in.Minutes > 1440 {
		return nil, &ErrInvalid{"minutes must be 15 to 1440"}
	}
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil || in.Timezone == "Local" {
		return nil, &ErrInvalid{"unknown time zone " + in.Timezone + "; use a name such as Europe/Berlin"}
	}
	switch in.Kind {
	case "weekly":
		slices.Sort(in.Days)
		in.Days = slices.Compact(in.Days)
		if len(in.Days) == 0 || in.Days[0] < 0 || in.Days[len(in.Days)-1] > 6 {
			return nil, &ErrInvalid{"days must name at least one day, 0 (Sunday) to 6"}
		}
		if !clockRe.MatchString(in.StartTime) {
			return nil, &ErrInvalid{"start_time must be HH:MM"}
		}
		in.StartsAt = nil
	case "once":
		if in.StartsAt == nil || !in.StartsAt.Add(time.Duration(in.Minutes)*time.Minute).After(time.Now()) {
			return nil, &ErrInvalid{"starts_at must be given, and the window must not be over already"}
		}
		in.Days, in.StartTime = nil, ""
		// On its own it would say nothing: the environment is open all the time.
		cur, err := inForce(ctx, tx, tenantID, "")
		if err != nil {
			return nil, err
		}
		for _, e := range in.Environments {
			if !slices.ContainsFunc(cur, func(w Window) bool { return w.Kind == "weekly" && slices.Contains(w.Environments, e) }) {
				return nil, &ErrInvalid{"a window for one occasion adds to weekly windows, and " + e + " has none; its changes start at any time"}
			}
		}
	default:
		return nil, &ErrInvalid{"kind must be weekly or once"}
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM maintenance_windows WHERE ended_at IS NULL AND (kind='weekly' OR starts_at>now()-interval '1 day')`).Scan(&n); err != nil {
		return nil, err
	}
	if n >= maxWindows {
		return nil, &ErrConflict{fmt.Sprintf("there are already %d windows; end one first", maxWindows)}
	}
	if in.Days == nil {
		in.Days = []int{}
	}
	w, err := scanWindow(tx.QueryRow(ctx, `INSERT INTO maintenance_windows(id,tenant_id,cell_id,name,environments,kind,days,start_time,timezone,starts_at,minutes,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING `+windowCols,
		ids.New(), tenantID, cellID, in.Name, in.Environments, in.Kind, in.Days, in.StartTime, in.Timezone, in.StartsAt, in.Minutes, actor))
	return &w, err
}

// EndWindow takes a window out of force. Ending the last weekly window of an environment opens it.
func (s *Service) EndWindow(ctx context.Context, tx pgx.Tx, id, actor, reason string) (*Window, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, &ErrInvalid{"say why the window ends"}
	}
	w, err := scanWindow(tx.QueryRow(ctx, `UPDATE maintenance_windows SET ended_at=now(),ended_by=$2,end_reason=$3 WHERE id=$1 AND ended_at IS NULL RETURNING `+windowCols, id, actor, reason))
	if err == pgx.ErrNoRows {
		var there bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM maintenance_windows WHERE id=$1)`, id).Scan(&there); err != nil {
			return nil, err
		}
		if there {
			return nil, &ErrConflict{"the window was already ended"}
		}
		return nil, db.ErrNotFound
	}
	return &w, err
}

// inForce lists the windows of an environment, or of all with an empty one.
func inForce(ctx context.Context, tx pgx.Tx, tenantID, environment string) ([]Window, error) {
	return collectWindows(tx.Query(ctx, `SELECT `+windowCols+` FROM maintenance_windows WHERE tenant_id=$1 AND ended_at IS NULL AND ($2='' OR $2=ANY(environments))`, tenantID, environment))
}

// nextStart says when a change to environment may start: nil means now.
func nextStart(ws []Window, now time.Time) (*time.Time, string) {
	if !slices.ContainsFunc(ws, func(w Window) bool { return w.Kind == "weekly" }) {
		return nil, ""
	}
	var next *time.Time
	name := ""
	for i := range ws {
		from, _, ok := ws[i].opening(now)
		if !ok {
			continue
		}
		if !now.Before(from) {
			return nil, ""
		}
		if next == nil || from.Before(*next) {
			next, name = &from, ws[i].Name
		}
	}
	if next == nil { // a weekly window always comes again; only a broken entry gets here
		t := now.Add(24 * time.Hour)
		return &t, ""
	}
	return next, name
}

// unwindowed are changes that do not wait: a failover repairs an outage that is going on.
var unwindowed = []string{"failover"}

// start dispatches an approved change, or lets it wait for the next window of its environment.
func (s *Service) start(ctx context.Context, tx pgx.Tx, tenantID, cellID string, in jobs.ChangeInput, actor string) error {
	var env, origin string
	if err := tx.QueryRow(ctx, `SELECT environment,origin FROM change_requests WHERE id=$1`, in.ChangeID).Scan(&env, &origin); err != nil {
		return err
	}
	if !slices.Contains(unwindowed, origin) {
		if held, err := s.holdForUpdate(ctx, tx, tenantID, cellID, in.ChangeID); held || err != nil {
			return err
		}
		ws, err := inForce(ctx, tx, tenantID, env)
		if err != nil {
			return err
		}
		if at, name := nextStart(ws, time.Now()); at != nil {
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET scheduled_for=$2, updated_at=now() WHERE id=$1`, in.ChangeID, *at); err != nil {
				return err
			}
			return s.event(ctx, tx, tenantID, cellID, in.ChangeID, StatusApproved, StatusApproved, "system", waits(env, name, *at))
		}
	}
	return s.dispatchApply(ctx, tx, tenantID, cellID, in, actor)
}

// updatePause is the longest that an update of the installation holds changes, in case nobody
// finishes it.
const updatePause = "30 minutes"

// holdForUpdate lets a change wait while a person installs a new version of AETHERION, so that
// nothing starts that the switch would cut off. It is looked at again every minute.
func (s *Service) holdForUpdate(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID string) (bool, error) {
	var held, told bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_updates WHERE cell_id=$1 AND status='installing' AND started_at>now()-$2::interval),
		(SELECT scheduled_for IS NOT NULL FROM change_requests WHERE id=$3)`, cellID, updatePause, changeID).Scan(&held, &told); err != nil || !held {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET scheduled_for=now()+interval '1 minute', updated_at=now() WHERE id=$1`, changeID); err != nil || told {
		return true, err
	}
	return true, s.event(ctx, tx, tenantID, cellID, changeID, StatusApproved, StatusApproved, "system", "a new version of AETHERION is being installed; the change starts when that is over")
}

func waits(env, name string, at time.Time) string {
	return fmt.Sprintf("changes to %s start only in a maintenance window; waiting for %q, which opens %s", env, name, at.UTC().Format("2006-01-02 15:04 MST"))
}

// stricter says what a decision asks for now that it did not when the change was approved.
func stricter(now, then authz.ChangeDecision) string {
	switch {
	case now.Effect == authz.EffectDeny:
		return "policy denies it now: " + reasonsText(now)
	case now.Effect != authz.EffectRequireApproval:
		return ""
	case frozen(now) && !frozen(then):
		return "a change freeze began after it was approved"
	case then.Effect != authz.EffectRequireApproval:
		return "policy asks for an approval now: " + reasonsText(now)
	case max(now.MinApprovals, 1) > max(then.MinApprovals, 1):
		return "policy asks for more approvals now"
	}
	for _, r := range then.RequiredRoles {
		if !slices.Contains(now.RequiredRoles, r) {
			return "policy asks for a more senior approval now"
		}
	}
	return ""
}

// release starts a waiting change whose window is open, or that somebody starts outside its window.
func (s *Service) release(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, actor string, outside bool) error {
	var status string
	var waiting *time.Time
	if err := tx.QueryRow(ctx, `SELECT status,scheduled_for FROM change_requests WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, changeID, tenantID).Scan(&status, &waiting); err != nil {
		return db.NotFound(err)
	}
	if status != StatusApproved || waiting == nil {
		return &ErrConflict{"the change is not waiting for a maintenance window"}
	}
	c, err := s.Get(ctx, tx, changeID)
	if err != nil {
		return err
	}
	if !outside {
		if held, err := s.holdForUpdate(ctx, tx, tenantID, cellID, changeID); held || err != nil {
			return err
		}
		ws, err := inForce(ctx, tx, tenantID, c.Environment)
		if err != nil {
			return err
		}
		if at, name := nextStart(ws, time.Now()); at != nil {
			if at.Equal(*waiting) {
				return nil
			}
			if _, err := tx.Exec(ctx, `UPDATE change_requests SET scheduled_for=$2, updated_at=now() WHERE id=$1`, changeID, *at); err != nil {
				return err
			}
			return s.event(ctx, tx, tenantID, cellID, changeID, StatusApproved, StatusApproved, "system", waits(c.Environment, name, *at))
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE change_requests SET scheduled_for=NULL WHERE id=$1`, changeID); err != nil {
		return err
	}
	conn, err := s.Discovery.Get(ctx, tx, c.ConnectionID)
	if err != nil {
		return err
	}
	in := jobs.ChangeInput{ChangeID: changeID, Connection: conn.Ref(), Request: provider.ChangeRequest{Operation: c.Operation, Params: c.Params}, PlanDigest: c.PlanDigest}
	why := ""
	if c.policyInput != nil {
		var then authz.ChangeDecision
		_ = json.Unmarshal(c.Policy, &then)
		why = stricter(s.EvaluatePolicy(ctx, tx, tenantID, *c.policyInput), then)
	}
	if why == "" && c.connDigest != "" && c.connDigest != connectionDigest(conn.Ref()) {
		why = "the connection was edited after the plan was made"
	}
	if why == "" {
		return s.dispatchApply(ctx, tx, tenantID, cellID, in, actor)
	}
	// Planning again evaluates policy from the start and asks for the approvals that it needs now.
	return s.replan(ctx, tx, tenantID, cellID, c, in, StatusApproved, actor, why)
}

// StartNow starts a waiting change outside its window. An admin or owner who did not ask for the
// change may, with a reason.
func (s *Service) StartNow(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID string, by Approver, reason, requestID string) (*Change, error) {
	c, err := s.Get(ctx, tx, changeID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(reason) == "" {
		return nil, &ErrInvalid{"say why this change cannot wait for its window"}
	}
	d := authz.ChangeDecision{RequiredRoles: []string{"admin", "owner"}}
	role, _, why := by.pick(d, c)
	if role == "" {
		return nil, &ErrForbidden{why}
	}
	if err := s.release(ctx, tx, tenantID, cellID, changeID, by.Actor, true); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: by.Actor, ActorKind: "user", Action: "change.start_outside_window", Target: "change:" + changeID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason, "role": role, "would_start": c.ScheduledFor}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, changeID)
}

// OutsideWindow says why something that is no change, such as a migration cutover, should not happen
// in environment now ("" when it may).
func OutsideWindow(ctx context.Context, tx pgx.Tx, tenantID, environment string) (string, error) {
	ws, err := inForce(ctx, tx, tenantID, environment)
	if err != nil {
		return "", err
	}
	if at, name := nextStart(ws, time.Now()); at != nil {
		return fmt.Sprintf("%s is changed only in maintenance windows; %q opens %s", environment, name, at.UTC().Format("2006-01-02 15:04 MST")), nil
	}
	return "", nil
}

// Tick looks at every change that waits for a window and starts those that may.
func (s *Service) Tick(ctx context.Context, log *slog.Logger) error {
	type waiting struct{ id, tenant, cell string }
	var due []waiting
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id::text,c.tenant_id::text,c.cell_id FROM change_requests c WHERE c.status='approved' AND c.scheduled_for IS NOT NULL
			AND (c.scheduled_for<=now() OR EXISTS (SELECT 1 FROM maintenance_windows w WHERE w.tenant_id=c.tenant_id AND greatest(w.created_at,w.ended_at)>now()-interval '10 minutes'))
			ORDER BY c.scheduled_for LIMIT 500`)
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (w waiting, err error) {
			err = r.Scan(&w.id, &w.tenant, &w.cell)
			return
		})
		return err
	}); err != nil {
		return err
	}
	for _, w := range due {
		if err := s.DB.InTenant(ctx, w.tenant, func(tx pgx.Tx) error { return s.release(ctx, tx, w.tenant, w.cell, w.id, "system", false) }); err != nil && log != nil {
			log.Warn("change could not start in its window", "change", w.id, "err", err)
		}
	}
	return nil
}

// RunWindows runs Tick until ctx ends.
func (s *Service) RunWindows(ctx context.Context, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Tick(ctx, log); err != nil && log != nil {
				log.Warn("maintenance windows", "err", err)
			}
		}
	}
}
