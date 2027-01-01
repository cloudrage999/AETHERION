package authority

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Emergency access gives a person a higher role for at most some hours. Members an administrator put
// on the list take it at once and somebody else reviews each use afterwards. Everyone else asks, and
// a second person decides first. It works only for a signed-in person, not for API tokens.

// maxReviewed bounds how many audit entries of one use are kept as evidence.
const maxReviewed = 1000

var emergencyRoles = []string{"operator", "approver", "admin"}

// EmergencyMember may take emergency access without asking first.
type EmergencyMember struct {
	UserID     string    `json:"user_id"`
	Email      string    `json:"email"`
	Role       string    `json:"role"`
	MaxMinutes int       `json:"max_minutes"`
	AddedBy    string    `json:"added_by"`
	AddedAt    time.Time `json:"added_at"`
}

// EmergencyMembers lists them.
func (s *Service) EmergencyMembers(ctx context.Context, tx pgx.Tx) ([]EmergencyMember, error) {
	rows, err := tx.Query(ctx, `SELECT e.user_id,u.email,e.role,e.max_minutes,e.added_by,e.added_at FROM emergency_members e JOIN users u ON u.id=e.user_id ORDER BY u.email`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (m EmergencyMember, err error) {
		err = r.Scan(&m.UserID, &m.Email, &m.Role, &m.MaxMinutes, &m.AddedBy, &m.AddedAt)
		return
	})
}

// PutEmergencyMember adds or changes an entry of the list.
func (s *Service) PutEmergencyMember(ctx context.Context, tx pgx.Tx, c Caller, userID, role string, maxMinutes int) (*EmergencyMember, error) {
	if !slices.Contains(emergencyRoles, role) {
		return nil, fail(400, "role must be one of %s", strings.Join(emergencyRoles, ", "))
	}
	if maxMinutes < 15 || maxMinutes > 480 {
		return nil, fail(400, "max_minutes must be 15 to 480")
	}
	if userID == c.UserID {
		return nil, fail(403, "someone else has to put you on the list")
	}
	email, err := human(ctx, tx, c.TenantID, userID)
	if err != nil {
		return nil, err
	}
	m := &EmergencyMember{UserID: userID, Email: email, Role: role, MaxMinutes: maxMinutes, AddedBy: c.Actor}
	if err := tx.QueryRow(ctx, `INSERT INTO emergency_members(tenant_id,cell_id,user_id,role,max_minutes,added_by) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role,max_minutes=EXCLUDED.max_minutes,added_by=EXCLUDED.added_by,added_at=now() RETURNING added_at`,
		c.TenantID, c.CellID, userID, role, maxMinutes, c.Actor).Scan(&m.AddedAt); err != nil {
		return nil, err
	}
	return m, record(ctx, tx, c.TenantID, c.CellID, c.Actor, "emergency_member.put", "user:"+userID, c.RequestID, map[string]any{"email": email, "role": role, "max_minutes": maxMinutes})
}

// RemoveEmergencyMember takes a person off the list and ends the access they are using.
func (s *Service) RemoveEmergencyMember(ctx context.Context, tx pgx.Tx, c Caller, userID string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM emergency_members WHERE user_id=$1`, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `UPDATE emergency_access SET ended_at=now(),ended_by=$2 WHERE user_id=$1 AND status='granted' AND ended_at IS NULL AND expires_at>now()`, userID, c.Actor); err != nil {
		return err
	}
	return record(ctx, tx, c.TenantID, c.CellID, c.Actor, "emergency_member.remove", "user:"+userID, c.RequestID, nil)
}

// Emergency is one use of emergency access, or a request for it.
type Emergency struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	Email        string     `json:"email"`
	Role         string     `json:"role"`
	Reason       string     `json:"reason"`
	Minutes      int        `json:"minutes"`
	State        string     `json:"state"` // pending | active | over | denied | lapsed
	RequestedAt  time.Time  `json:"requested_at"`
	DecidedBy    *string    `json:"decided_by,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
	StartsAt     *time.Time `json:"starts_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	EndedBy      *string    `json:"ended_by,omitempty"`
	NeedsReview  bool       `json:"needs_review"` // over, and nobody has reviewed it yet
	ReviewedBy   *string    `json:"reviewed_by,omitempty"`
	ReviewedAt   *time.Time `json:"reviewed_at,omitempty"`
	Justified    *bool      `json:"justified,omitempty"`
	ReviewNote   string     `json:"review_note,omitempty"`
	EvidenceID   *string    `json:"evidence_id,omitempty"`
	actor        string
}

// pendingTTLSQL is how long a request can be granted.
const pendingTTLSQL = `interval '4 hours'`

const emergencySelect = `SELECT e.id,e.user_id,u.email,e.actor,e.role,e.reason,e.minutes,
	CASE WHEN e.status='denied' THEN 'denied' WHEN e.status='pending' THEN CASE WHEN e.requested_at>now()-` + pendingTTLSQL + ` THEN 'pending' ELSE 'lapsed' END
		WHEN e.ended_at IS NULL AND e.expires_at>now() THEN 'active' ELSE 'over' END,
	e.requested_at,e.decided_by,e.decision_note,e.starts_at,e.expires_at,e.ended_at,e.ended_by,
	e.needs_review AND e.reviewed_at IS NULL AND (e.ended_at IS NOT NULL OR e.expires_at<=now()),e.reviewed_by,e.reviewed_at,e.justified,e.review_note,e.evidence_id::text
	FROM emergency_access e JOIN users u ON u.id=e.user_id `

func scanEmergency(r pgx.Row) (*Emergency, error) {
	x := &Emergency{}
	return x, r.Scan(&x.ID, &x.UserID, &x.Email, &x.actor, &x.Role, &x.Reason, &x.Minutes, &x.State, &x.RequestedAt, &x.DecidedBy, &x.DecisionNote, &x.StartsAt, &x.ExpiresAt,
		&x.EndedAt, &x.EndedBy, &x.NeedsReview, &x.ReviewedBy, &x.ReviewedAt, &x.Justified, &x.ReviewNote, &x.EvidenceID)
}

// Emergencies lists uses and requests, newest first, and what still waits for somebody before the rest.
func (s *Service) Emergencies(ctx context.Context, tx pgx.Tx, limit int) ([]Emergency, error) {
	rows, err := tx.Query(ctx, emergencySelect+`ORDER BY (e.status='pending' AND e.requested_at>now()-`+pendingTTLSQL+`) DESC, (e.needs_review AND e.reviewed_at IS NULL) DESC, e.requested_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Emergency, error) {
		x, err := scanEmergency(r)
		return *x, err
	})
}

func (s *Service) emergency(ctx context.Context, tx pgx.Tx, id string, lock bool) (*Emergency, error) {
	q := emergencySelect + `WHERE e.id=$1`
	if lock {
		q += ` FOR UPDATE OF e`
	}
	x, err := scanEmergency(tx.QueryRow(ctx, q, id))
	return x, db.NotFound(err)
}

// EmergencyInput asks for emergency access.
type EmergencyInput struct {
	Role    string `json:"role"` // default for members on the list: their entry's role
	Reason  string `json:"reason"`
	Minutes int    `json:"minutes"` // default 60
}

// TakeEmergency gives a member on the list the access at once, within their entry, and otherwise
// opens a request for a second person.
func (s *Service) TakeEmergency(ctx context.Context, tx pgx.Tx, c Caller, in EmergencyInput) (*Emergency, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) < 10 || len(in.Reason) > 1000 {
		return nil, fail(400, "say what happened and what you will do, in 10 to 1000 characters")
	}
	// One request at a time, so two at once cannot both pass the check below.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM memberships WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, c.TenantID, c.UserID); err != nil {
		return nil, err
	}
	var listed string
	limit := 480
	err := tx.QueryRow(ctx, `SELECT role,max_minutes FROM emergency_members WHERE user_id=$1`, c.UserID).Scan(&listed, &limit)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	if in.Role == "" {
		in.Role = listed
	}
	if in.Minutes == 0 {
		in.Minutes = min(60, limit)
	}
	if !slices.Contains(emergencyRoles, in.Role) {
		return nil, fail(400, "role must be one of %s", strings.Join(emergencyRoles, ", "))
	}
	if in.Minutes < 15 || in.Minutes > 480 {
		return nil, fail(400, "minutes must be 15 to 480")
	}
	x := authz.Extra{Role: in.Role, Never: Withheld}
	if len(authz.Permissions(c.Role, []authz.Extra{x})) == len(authz.Roles[c.Role]) {
		return nil, fail(409, "your role already allows everything emergency access as %s would", in.Role)
	}
	var open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM emergency_access WHERE user_id=$1 AND ((status='granted' AND ended_at IS NULL AND expires_at>now()) OR (status='pending' AND requested_at>now()-`+pendingTTLSQL+`)))`,
		c.UserID).Scan(&open); err != nil {
		return nil, err
	}
	if open {
		return nil, fail(409, "you already have emergency access or an open request for it")
	}
	id := ids.New()
	atOnce := listed == in.Role && in.Minutes <= limit
	status, event := "pending", "emergency_access.requested"
	if atOnce {
		status, event = "granted", "emergency_access.started"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO emergency_access(id,tenant_id,cell_id,user_id,actor,role,reason,minutes,status,starts_at,expires_at,needs_review)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,CASE WHEN $10 THEN now() END,CASE WHEN $10 THEN now()+make_interval(mins=>$8) END,$10)`,
		id, c.TenantID, c.CellID, c.UserID, c.Actor, in.Role, in.Reason, in.Minutes, status, atOnce); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, c.TenantID, c.CellID, c.Actor, event, "emergency_access:"+id, c.RequestID, map[string]any{"role": in.Role, "minutes": in.Minutes, "reason": in.Reason}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, c.TenantID, c.CellID, event, c.RequestID, "", map[string]any{"emergency_id": id, "user_id": c.UserID, "user": c.Actor, "role": in.Role, "minutes": in.Minutes, "reason": in.Reason}); err != nil {
		return nil, err
	}
	return s.emergency(ctx, tx, id, false)
}

// DecideEmergency grants or denies a request. Nobody decides on their own.
func (s *Service) DecideEmergency(ctx context.Context, tx pgx.Tx, c Caller, id string, approve bool, note string) (*Emergency, error) {
	x, err := s.emergency(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if x.UserID == c.UserID {
		return nil, fail(403, "someone else has to decide on your request")
	}
	if x.State != "pending" {
		return nil, fail(409, "this request is %s", x.State)
	}
	action := "emergency_access.denied"
	if approve {
		action = "emergency_access.started"
	}
	if _, err := tx.Exec(ctx, `UPDATE emergency_access SET status=CASE WHEN $2 THEN 'granted' ELSE 'denied' END,decided_by=$3,decided_at=now(),decision_note=$4,
		starts_at=CASE WHEN $2 THEN now() END,expires_at=CASE WHEN $2 THEN now()+make_interval(mins=>minutes) END WHERE id=$1`, id, approve, c.Actor, strings.TrimSpace(note)); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, c.TenantID, c.CellID, c.Actor, action, "emergency_access:"+id, c.RequestID, map[string]any{"user": x.actor, "role": x.Role, "minutes": x.Minutes, "note": note}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, c.TenantID, c.CellID, "emergency_access.decided", c.RequestID, "", map[string]any{"emergency_id": id, "user_id": x.UserID, "approved": approve, "by": c.Actor}); err != nil {
		return nil, err
	}
	return s.emergency(ctx, tx, id, false)
}

// EndEmergency ends access before its time. Whoever uses it and any administrator may.
func (s *Service) EndEmergency(ctx context.Context, tx pgx.Tx, c Caller, id string) (*Emergency, error) {
	x, err := s.emergency(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if x.UserID != c.UserID && !slices.Contains(authz.Roles[c.Role], authz.MembersManage) {
		return nil, fail(403, "only the person using it and an administrator can end this")
	}
	if x.State != "active" {
		return nil, fail(409, "this access is %s", x.State)
	}
	if _, err := tx.Exec(ctx, `UPDATE emergency_access SET ended_at=now(),ended_by=$2 WHERE id=$1`, id, c.Actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, c.TenantID, c.CellID, c.Actor, "emergency_access.ended", "emergency_access:"+id, c.RequestID, map[string]any{"user": x.actor}); err != nil {
		return nil, err
	}
	return s.emergency(ctx, tx, id, false)
}

// ReviewEmergency records what a second person thinks of a use that is over, with everything the
// audit log holds of that person in that time as evidence.
func (s *Service) ReviewEmergency(ctx context.Context, tx pgx.Tx, c Caller, id string, justified bool, note string) (*Emergency, error) {
	note = strings.TrimSpace(note)
	if note == "" || len(note) > 1000 {
		return nil, fail(400, "say what you found, in up to 1000 characters")
	}
	x, err := s.emergency(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if x.UserID == c.UserID {
		return nil, fail(403, "someone else has to review your use of emergency access")
	}
	if x.State != "over" {
		return nil, fail(409, "this access is %s; it is reviewed once it is over", x.State)
	}
	if x.ReviewedAt != nil {
		return nil, fail(409, "this was already reviewed")
	}
	done, more, err := s.Actions(ctx, tx, x)
	if err != nil {
		return nil, err
	}
	var items []evidence.BundleItem
	for _, it := range []struct {
		name string
		v    any
	}{{"access", x}, {"actions", done}, {"review", map[string]any{"by": c.Actor, "justified": justified, "note": note}}} {
		b, err := evidence.NewItem(it.name, it.v)
		if err != nil {
			return nil, err
		}
		items = append(items, b)
	}
	ev, err := s.Evidence.Save(ctx, tx, c.TenantID, c.CellID, &evidence.Bundle{Subject: "emergency_access:" + id, Kind: "emergency_access", CreatedAt: time.Now().UTC(), Items: items,
		Summary: map[string]any{"user": x.actor, "role": x.Role, "reviewed_by": c.Actor, "justified": justified, "actions": len(done), "actions_truncated": more}})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE emergency_access SET reviewed_by=$2,reviewed_at=now(),justified=$3,review_note=$4,evidence_id=$5 WHERE id=$1`, id, c.Actor, justified, note, ev.ID); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, c.TenantID, c.CellID, c.Actor, "emergency_access.reviewed", "emergency_access:"+id, c.RequestID,
		map[string]any{"user": x.actor, "justified": justified, "note": note, "evidence_id": ev.ID, "actions": len(done)}); err != nil {
		return nil, err
	}
	return s.emergency(ctx, tx, id, false)
}

// Action is one audit entry of a use.
type Action struct {
	Seq     int64          `json:"seq"`
	At      time.Time      `json:"at"`
	Action  string         `json:"action"`
	Target  string         `json:"target"`
	Outcome string         `json:"outcome"`
	Payload map[string]any `json:"payload"`
}

// EmergencyDetail is a use with what the person did in that time.
type EmergencyDetail struct {
	Emergency
	Actions   []Action `json:"actions"`
	Truncated bool     `json:"actions_truncated"`
}

// GetEmergency returns one use with its actions.
func (s *Service) GetEmergency(ctx context.Context, tx pgx.Tx, id string) (*EmergencyDetail, error) {
	x, err := s.emergency(ctx, tx, id, false)
	if err != nil {
		return nil, err
	}
	d := &EmergencyDetail{Emergency: *x, Actions: []Action{}}
	if x.StartsAt != nil {
		d.Actions, d.Truncated, err = s.Actions(ctx, tx, x)
	}
	return d, err
}

// Actions reads what the audit log holds of the person while the access lasted.
func (s *Service) Actions(ctx context.Context, tx pgx.Tx, x *Emergency) ([]Action, bool, error) {
	until := *x.ExpiresAt
	if x.EndedAt != nil && x.EndedAt.Before(until) {
		until = *x.EndedAt
	}
	rows, err := tx.Query(ctx, `SELECT seq,ts,action,target,outcome,payload FROM audit_log WHERE actor=$1 AND ts>=$2 AND ts<=$3 ORDER BY seq LIMIT $4`, x.actor, *x.StartsAt, until, maxReviewed+1)
	if err != nil {
		return nil, false, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (a Action, err error) {
		err = r.Scan(&a.Seq, &a.At, &a.Action, &a.Target, &a.Outcome, &a.Payload)
		return
	})
	if err != nil {
		return nil, false, err
	}
	if out == nil {
		out = []Action{}
	}
	if len(out) > maxReviewed {
		return out[:maxReviewed], true, nil
	}
	return out, false, nil
}
