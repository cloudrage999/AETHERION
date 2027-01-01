// Package authority lets a person act beyond their role for a while, on the record: as a stand-in who
// takes approvals for someone who is away, and with emergency access that ends by itself and is
// reviewed afterwards. The membership is never changed, so nothing has to be taken back.
package authority

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func fail(code int, f string, a ...any) error { return &Error{code, fmt.Sprintf(f, a...)} }

// Service stores stand-ins and emergency access.
type Service struct {
	Evidence *evidence.Service
}

// Delegable are the approvals a stand-in can take. The modules behind them check that nobody decides
// on a request of their own, and the API checks the same for the person who is stood in for.
var Delegable = []string{authz.ChangeApprove, authz.MigrationApprove, authz.RemoteApprove}

// Withheld is what emergency access never grants: with it, a person could make the access permanent,
// change who checks it, change what is kept about it, or go on under the name of an AI agent.
var Withheld = []string{authz.OrgAdmin, authz.MembersManage, authz.TokenManage, authz.AIAgents, authz.PolicyManage, authz.ComplianceManage, authz.BrokerApprove}

// Extra is extra authority in force, with the person or the record it comes from.
type Extra struct {
	authz.Extra
	ID       string
	TenantID string
	// Set for a stand-in: who is stood in for.
	ForUser  string
	ForActor string
	Until    time.Time
}

// Load reads the extra authority of a user that is in force now, in one organization or, with an
// empty tenantID, in all of them (system tx). A stand-in has what the other person's role grants at
// this moment: nothing once that person has left, is disabled, or has lost the role.
func Load(ctx context.Context, tx pgx.Tx, tenantID, userID string) ([]Extra, error) {
	rows, err := tx.Query(ctx, `SELECT 'stand_in', s.id::text, s.tenant_id::text, m.role, s.permissions, u.id::text, u.email, s.ends_at
		FROM approval_stand_ins s JOIN users u ON u.id=s.from_user AND NOT u.disabled JOIN memberships m ON m.tenant_id=s.tenant_id AND m.user_id=s.from_user
		WHERE s.to_user=$2 AND ($1='' OR s.tenant_id::text=$1) AND s.ended_at IS NULL AND s.starts_at<=now() AND s.ends_at>now()
		UNION ALL SELECT 'emergency', e.id::text, e.tenant_id::text, e.role, NULL, '', '', e.expires_at FROM emergency_access e
		WHERE e.user_id=$2 AND ($1='' OR e.tenant_id::text=$1) AND e.status='granted' AND e.ended_at IS NULL AND e.expires_at>now() ORDER BY 8 DESC`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (x Extra, err error) {
		var kind, email string
		if err = r.Scan(&kind, &x.ID, &x.TenantID, &x.Role, &x.Only, &x.ForUser, &email, &x.Until); err != nil {
			return
		}
		if kind == "emergency" {
			x.Only, x.Never, x.Why = nil, Withheld, "emergency access as "+x.Role
		} else {
			x.ForActor, x.Why = "user:"+email, "standing in for "+email
		}
		return
	})
}

// Plain drops what only this package needs.
func Plain(xs []Extra) []authz.Extra {
	var out []authz.Extra
	for _, x := range xs {
		out = append(out, x.Extra)
	}
	return out
}

func record(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target, requestID string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: action, Target: target, Outcome: "success", RequestID: requestID, Payload: payload})
	return err
}

// Caller is who asks.
type Caller struct {
	TenantID, CellID, UserID, Actor, RequestID string
	Role                                       string // the membership's role, without extra authority
}

// ---- stand-ins ----

// MaxStandIn bounds a stand-in; whoever is away for longer hands the role over.
const MaxStandIn = 30 * 24 * time.Hour

// StandIn is a period in which one member takes approvals for another.
type StandIn struct {
	ID          string     `json:"id"`
	FromUser    string     `json:"from_user"`
	FromEmail   string     `json:"from_email"`
	ToUser      string     `json:"to_user"`
	ToEmail     string     `json:"to_email"`
	Permissions []string   `json:"permissions"`
	Reason      string     `json:"reason"`
	StartsAt    time.Time  `json:"starts_at"`
	EndsAt      time.Time  `json:"ends_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	EndedBy     *string    `json:"ended_by,omitempty"`
	State       string     `json:"state"` // scheduled | active | over | ended
}

// StandInInput names a stand-in for the caller.
type StandInInput struct {
	ToUser      string     `json:"to_user"`
	Permissions []string   `json:"permissions"` // default: every delegable approval the caller's role grants
	Reason      string     `json:"reason"`
	StartsAt    *time.Time `json:"starts_at"` // default: now
	EndsAt      time.Time  `json:"ends_at"`
}

const standInSelect = `SELECT s.id,s.from_user,f.email,s.to_user,t.email,s.permissions,s.reason,s.starts_at,s.ends_at,s.ended_at,s.ended_by,
	CASE WHEN s.ended_at IS NOT NULL THEN 'ended' WHEN s.ends_at<=now() THEN 'over' WHEN s.starts_at>now() THEN 'scheduled' ELSE 'active' END
	FROM approval_stand_ins s JOIN users f ON f.id=s.from_user JOIN users t ON t.id=s.to_user `

func scanStandIn(r pgx.Row) (*StandIn, error) {
	x := &StandIn{}
	return x, r.Scan(&x.ID, &x.FromUser, &x.FromEmail, &x.ToUser, &x.ToEmail, &x.Permissions, &x.Reason, &x.StartsAt, &x.EndsAt, &x.EndedAt, &x.EndedBy, &x.State)
}

// StandIns lists active and scheduled stand-ins first, then the most recent past ones.
func (s *Service) StandIns(ctx context.Context, tx pgx.Tx) ([]StandIn, error) {
	rows, err := tx.Query(ctx, standInSelect+`ORDER BY (s.ended_at IS NULL AND s.ends_at>now()) DESC, s.starts_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (StandIn, error) {
		x, err := scanStandIn(r)
		return *x, err
	})
}

// human reports an enabled human member's email.
func human(ctx context.Context, tx pgx.Tx, tenantID, userID string) (string, error) {
	var email string
	if !ids.Valid(userID) {
		return "", fail(400, "choose a member")
	}
	err := tx.QueryRow(ctx, `SELECT u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND m.user_id=$2 AND u.kind='human' AND NOT u.disabled`, tenantID, userID).Scan(&email)
	if err == pgx.ErrNoRows {
		return "", fail(400, "only a person who is a member can do this")
	}
	return email, err
}

// AddStandIn names a stand-in. People name one for themselves only: an administrator who could name
// themselves for somebody else would hold both halves of a decision that needs two people.
func (s *Service) AddStandIn(ctx context.Context, tx pgx.Tx, c Caller, in StandInInput) (*StandIn, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 1000 {
		return nil, fail(400, "say why, in up to 1000 characters")
	}
	if in.ToUser == c.UserID {
		return nil, fail(400, "choose someone else")
	}
	if _, err := human(ctx, tx, c.TenantID, in.ToUser); err != nil {
		return nil, err
	}
	var mine []string
	for _, p := range Delegable {
		if slices.Contains(authz.Roles[c.Role], p) {
			mine = append(mine, p)
		}
	}
	if len(mine) == 0 {
		return nil, fail(403, "your role takes no approvals, so nobody has to stand in for you")
	}
	if len(in.Permissions) == 0 {
		in.Permissions = mine
	}
	for _, p := range in.Permissions {
		if !slices.Contains(mine, p) {
			return nil, fail(400, "%s cannot be passed on; choose among %s", p, strings.Join(mine, ", "))
		}
	}
	now := time.Now()
	start := now
	if in.StartsAt != nil && in.StartsAt.After(now) {
		start = *in.StartsAt
	}
	if !in.EndsAt.After(start) {
		return nil, fail(400, "ends_at must be in the future and after starts_at")
	}
	if in.EndsAt.Sub(start) > MaxStandIn {
		return nil, fail(400, "a stand-in lasts at most %d days", int(MaxStandIn.Hours()/24))
	}
	var overlap bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM approval_stand_ins WHERE from_user=$1 AND ended_at IS NULL AND starts_at<$3 AND ends_at>$2)`, c.UserID, start, in.EndsAt).Scan(&overlap); err != nil {
		return nil, err
	}
	if overlap {
		return nil, fail(409, "someone already stands in for you in this time; end that first")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO approval_stand_ins(id,tenant_id,cell_id,from_user,to_user,permissions,reason,starts_at,ends_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,CASE WHEN $10 THEN now() ELSE $8::timestamptz END,$9)`, id, c.TenantID, c.CellID, c.UserID, in.ToUser, in.Permissions, in.Reason, start, in.EndsAt, start.Equal(now)); err != nil {
		return nil, err
	}
	x, err := scanStandIn(tx.QueryRow(ctx, standInSelect+`WHERE s.id=$1`, id))
	if err != nil {
		return nil, err
	}
	if err := record(ctx, tx, c.TenantID, c.CellID, c.Actor, "stand_in.create", "stand_in:"+id, c.RequestID,
		map[string]any{"to": x.ToEmail, "permissions": x.Permissions, "reason": x.Reason, "starts_at": x.StartsAt, "ends_at": x.EndsAt}); err != nil {
		return nil, err
	}
	_, err = events.Publish(ctx, tx, c.TenantID, c.CellID, "stand_in.created", c.RequestID, "", map[string]any{"stand_in_id": id, "to_user": x.ToUser, "from": x.FromEmail, "ends_at": x.EndsAt})
	return x, err
}

// EndStandIn ends a stand-in early. The person who named it, the stand-in and an administrator may.
func (s *Service) EndStandIn(ctx context.Context, tx pgx.Tx, c Caller, id string) (*StandIn, error) {
	x, err := scanStandIn(tx.QueryRow(ctx, standInSelect+`WHERE s.id=$1 FOR UPDATE OF s`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if c.UserID != x.FromUser && c.UserID != x.ToUser && !slices.Contains(authz.Roles[c.Role], authz.MembersManage) {
		return nil, fail(403, "only the two people and an administrator can end this")
	}
	if x.State == "ended" || x.State == "over" {
		return nil, fail(409, "this is already over")
	}
	if _, err := tx.Exec(ctx, `UPDATE approval_stand_ins SET ended_at=now(),ended_by=$2 WHERE id=$1`, id, c.Actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, c.TenantID, c.CellID, c.Actor, "stand_in.end", "stand_in:"+id, c.RequestID, map[string]any{"from": x.FromEmail, "to": x.ToEmail}); err != nil {
		return nil, err
	}
	return scanStandIn(tx.QueryRow(ctx, standInSelect+`WHERE s.id=$1`, id))
}
