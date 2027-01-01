package change

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/policy"
)

// A freeze holds changes for the approval of an admin or owner, who must say why the change
// cannot wait. It only tightens policy: it denies nothing, so the emergency fix stays possible, and
// what was planned during a freeze can be approved as usual once it is over.

// RuleFreeze is the policy rule a freeze adds to a decision.
const RuleFreeze = "R030-change-freeze"

// MaxFreeze bounds a freeze; one that nobody remembers should end by itself.
const MaxFreeze = 90 * 24 * time.Hour

// Freeze is a period in which changes need senior approval.
type Freeze struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Reason       string     `json:"reason"`
	Environments []string   `json:"environments"` // empty: all
	StartsAt     time.Time  `json:"starts_at"`
	EndsAt       time.Time  `json:"ends_at"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	EndedBy      *string    `json:"ended_by,omitempty"`
	EndReason    *string    `json:"end_reason,omitempty"`
	State        string     `json:"state"` // scheduled | active | over | ended
}

// FreezeInput declares a freeze.
type FreezeInput struct {
	Name         string     `json:"name"`
	Reason       string     `json:"reason"`
	Environments []string   `json:"environments"`
	StartsAt     *time.Time `json:"starts_at"` // default: now
	EndsAt       time.Time  `json:"ends_at"`
}

const freezeCols = `id,name,reason,environments,starts_at,ends_at,created_by,created_at,ended_at,ended_by,end_reason,
	CASE WHEN ended_at IS NOT NULL THEN 'ended' WHEN ends_at<=now() THEN 'over' WHEN starts_at>now() THEN 'scheduled' ELSE 'active' END`

func scanFreeze(r pgx.Row) (Freeze, error) {
	var f Freeze
	err := r.Scan(&f.ID, &f.Name, &f.Reason, &f.Environments, &f.StartsAt, &f.EndsAt, &f.CreatedBy, &f.CreatedAt, &f.EndedAt, &f.EndedBy, &f.EndReason, &f.State)
	return f, err
}

// Freezes lists active and scheduled freezes first, then the most recent past ones.
func (s *Service) Freezes(ctx context.Context, tx pgx.Tx) ([]Freeze, error) {
	rows, err := tx.Query(ctx, `SELECT `+freezeCols+` FROM change_freezes ORDER BY (ended_at IS NULL AND ends_at>now()) DESC, starts_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Freeze, error) { return scanFreeze(r) })
}

// CreateFreeze declares a freeze.
func (s *Service) CreateFreeze(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in FreezeInput) (*Freeze, error) {
	in.Name, in.Reason = strings.TrimSpace(in.Name), strings.TrimSpace(in.Reason)
	if in.Name == "" || len(in.Name) > 120 || in.Reason == "" || len(in.Reason) > 1000 {
		return nil, &ErrInvalid{"a freeze needs a name (up to 120 characters) and a reason (up to 1000)"}
	}
	for _, e := range in.Environments {
		if !environments[e] {
			return nil, &ErrInvalid{"unknown environment " + e}
		}
	}
	slices.Sort(in.Environments)
	in.Environments = slices.Compact(in.Environments)
	if in.Environments == nil {
		in.Environments = []string{}
	}
	now := time.Now()
	start := now
	if in.StartsAt != nil && in.StartsAt.After(now) {
		start = *in.StartsAt
	}
	if !in.EndsAt.After(start) {
		return nil, &ErrInvalid{"ends_at must be in the future and after starts_at"}
	}
	if in.EndsAt.Sub(start) > MaxFreeze {
		return nil, &ErrInvalid{fmt.Sprintf("a freeze lasts at most %d days", int(MaxFreeze.Hours()/24))}
	}
	f, err := scanFreeze(tx.QueryRow(ctx, `INSERT INTO change_freezes(id,tenant_id,cell_id,name,reason,environments,starts_at,ends_at,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $10 THEN now() ELSE $7::timestamptz END,$8,$9) RETURNING `+freezeCols,
		ids.New(), tenantID, cellID, in.Name, in.Reason, in.Environments, start, in.EndsAt, actor, start.Equal(now)))
	return &f, err
}

// EndFreeze ends or calls off a freeze before its time.
func (s *Service) EndFreeze(ctx context.Context, tx pgx.Tx, id, actor, reason string) (*Freeze, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, &ErrInvalid{"say why the freeze ends early"}
	}
	f, err := scanFreeze(tx.QueryRow(ctx, `SELECT `+freezeCols+` FROM change_freezes WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if f.State == "ended" || f.State == "over" {
		return nil, &ErrConflict{"the freeze is already over"}
	}
	f, err = scanFreeze(tx.QueryRow(ctx, `UPDATE change_freezes SET ended_at=now(),ended_by=$2,end_reason=$3 WHERE id=$1 RETURNING `+freezeCols, id, actor, reason))
	return &f, err
}

// freeze tightens a decision while a freeze covers the environment. When freezes cannot be read,
// the change is held too.
func freeze(ctx context.Context, tx pgx.Tx, tenantID, environment string, d authz.ChangeDecision) authz.ChangeDecision {
	rows, err := tx.Query(ctx, `SELECT name,reason,ends_at FROM change_freezes WHERE tenant_id=$1 AND ended_at IS NULL AND starts_at<=now() AND ends_at>now()
		AND (environments='{}' OR $2=ANY(environments)) ORDER BY ends_at DESC`, tenantID, environment)
	if err != nil {
		return policy.Hold(d, RuleFreeze, "change freezes could not be read: "+err.Error())
	}
	type active struct {
		name, reason string
		until        time.Time
	}
	fs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (a active, err error) {
		err = r.Scan(&a.name, &a.reason, &a.until)
		return
	})
	if err != nil {
		return policy.Hold(d, RuleFreeze, "change freezes could not be read: "+err.Error())
	}
	for _, f := range fs {
		d = policy.Hold(d, RuleFreeze, fmt.Sprintf("change freeze %q until %s (%s): needs an admin or owner who says why it cannot wait",
			f.name, f.until.UTC().Format("2006-01-02 15:04 MST"), f.reason))
	}
	return d
}

func frozen(d authz.ChangeDecision) bool {
	return slices.ContainsFunc(d.Reasons, func(r authz.Reason) bool { return r.Rule == RuleFreeze })
}

// RuleWindow names the maintenance-window check of something that is no change.
const RuleWindow = "R031-maintenance-window"

// Hold is a reason why something other than a change, such as a migration cutover, needs an admin or
// owner who says why it cannot wait, as a change would.
type Hold struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// Holds lists what holds environment now: freezes, and the time outside its maintenance windows.
func Holds(ctx context.Context, tx pgx.Tx, tenantID, environment string) ([]Hold, error) {
	if !environments[environment] {
		return nil, &ErrInvalid{"unknown environment " + environment}
	}
	out := []Hold{}
	for _, r := range freeze(ctx, tx, tenantID, environment, authz.ChangeDecision{}).Reasons {
		out = append(out, Hold{r.Rule, r.Message})
	}
	why, err := OutsideWindow(ctx, tx, tenantID, environment)
	if why != "" {
		out = append(out, Hold{RuleWindow, why + ": needs an admin or owner who says why it cannot wait"})
	}
	return out, err
}

// PassHolds checks that a person with one of roles, who gives note as the reason, may go on in
// environment now. It returns what was overridden.
func PassHolds(ctx context.Context, tx pgx.Tx, tenantID, environment string, roles []string, note string) ([]Hold, error) {
	hs, err := Holds(ctx, tx, tenantID, environment)
	if err != nil || len(hs) == 0 {
		return hs, err
	}
	var why []string
	for _, h := range hs {
		why = append(why, h.Message)
	}
	if !slices.Contains(roles, "admin") && !slices.Contains(roles, "owner") {
		return nil, &ErrForbidden{strings.Join(why, "; ")}
	}
	if strings.TrimSpace(note) == "" {
		return nil, &ErrInvalid{"say in the note why this cannot wait: " + strings.Join(why, "; ")}
	}
	return hs, nil
}
