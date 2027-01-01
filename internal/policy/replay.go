package policy

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
)

// Replay limits.
const (
	ReplayMaxDays    = 365
	ReplayMaxChanges = 2000
	replayListed     = 100
)

// ReplayInput asks what a draft policy would have done to changes of the past.
type ReplayInput struct {
	Module string `json:"module"`
	Days   int    `json:"days"` // default 90
}

// ReplayedChange is a past change the draft would have treated more strictly.
type ReplayedChange struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Operation   string    `json:"operation"`
	Environment string    `json:"environment"`
	Status      string    `json:"status"` // how the change ended
	CreatedAt   time.Time `json:"created_at"`
	Was         string    `json:"was"` // the decision when it was planned
	Would       string    `json:"would"`
	Messages    []string  `json:"messages"`
}

// Replay is the result.
type Replay struct {
	Days           int              `json:"days"`
	Evaluated      int              `json:"evaluated"`
	WithoutRecord  int              `json:"without_record"` // planned before the facts a decision uses were kept
	Denied         int              `json:"denied"`
	NeedApproval   int              `json:"need_approval"` // needed none, or one less senior or fewer
	Unaffected     int              `json:"unaffected"`    // the draft adds nothing to the decision they had
	DeniedGood     int              `json:"denied_good"`   // denied although the change was checked and succeeded
	DeniedBad      int              `json:"denied_bad"`    // denied, and the change did not end well
	Failed         int              `json:"failed"`        // the draft could not be evaluated: in force, each of these would be held
	FirstError     string           `json:"first_error,omitempty"`
	Truncated      bool             `json:"truncated"` // only the newest changes of the period were evaluated
	Changes        []ReplayedChange `json:"changes"`
	ChangesOmitted int              `json:"changes_omitted"`
}

// Replay evaluates a draft on the facts recorded with past changes. It writes nothing.
func (s *Service) Replay(ctx context.Context, tx pgx.Tx, in ReplayInput) (*Replay, error) {
	if in.Days == 0 {
		in.Days = 90
	}
	if in.Days < 1 || in.Days > ReplayMaxDays {
		return nil, bad("days must be 1 to %d", ReplayMaxDays)
	}
	c, err := Compile(ctx, "draft", in.Module)
	if err != nil {
		return nil, err
	}
	out := &Replay{Days: in.Days, Changes: []ReplayedChange{}}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE created_at>now()-make_interval(days=>$1) AND policy IS NOT NULL AND policy_input IS NULL`, in.Days).Scan(&out.WithoutRecord); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id,title,operation,environment,status,created_at,policy_input,policy FROM change_requests
		WHERE created_at>now()-make_interval(days=>$1) AND policy_input IS NOT NULL AND policy IS NOT NULL ORDER BY created_at DESC, id DESC LIMIT $2`, in.Days, ReplayMaxChanges+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for rows.Next() {
		if out.Evaluated == ReplayMaxChanges || ctx.Err() != nil {
			out.Truncated = true
			break
		}
		var x ReplayedChange
		var facts authz.ChangeInput
		var was authz.ChangeDecision
		if err := rows.Scan(&x.ID, &x.Title, &x.Operation, &x.Environment, &x.Status, &x.CreatedAt, &facts, &was); err != nil {
			return nil, err
		}
		out.Evaluated++
		o, err := c.Eval(ctx, facts, was.Effect)
		if err != nil {
			out.Failed++
			if out.FirstError == "" {
				out.FirstError = err.Error()
			}
			continue
		}
		now := was
		for _, a := range o.Approval {
			now = escalate(now, a.Roles, max(a.MinApprovals, 1))
			x.Messages = append(x.Messages, a.Message)
		}
		if len(o.Deny) > 0 {
			now.Effect, x.Messages = authz.EffectDeny, o.Deny
		}
		x.Was, x.Would = was.Effect, now.Effect
		switch {
		case was.Effect == authz.EffectDeny || (now.Effect == was.Effect && now.MinApprovals == was.MinApprovals && len(now.RequiredRoles) == len(was.RequiredRoles)):
			out.Unaffected++
			continue
		case now.Effect == authz.EffectDeny:
			out.Denied++
			switch x.Status {
			case "succeeded":
				out.DeniedGood++
			case "failed", "verification_failed", "inconclusive", "partially_applied":
				out.DeniedBad++
			}
		default:
			out.NeedApproval++
		}
		if len(out.Changes) < replayListed {
			out.Changes = append(out.Changes, x)
		} else {
			out.ChangesOmitted++
		}
	}
	return out, rows.Err()
}
