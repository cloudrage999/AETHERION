package change

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Undo says whether and how a change can be taken back.
type Undo struct {
	Available bool `json:"available"`
	// Reason says why it is not available, or what to know first.
	Reason string `json:"reason,omitempty"`
	// ByHand is the provider's own description of how this operation is undone.
	ByHand    string         `json:"by_hand,omitempty"`
	Operation string         `json:"operation,omitempty"`
	Title     string         `json:"title,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
	// Destructive is whether the undo itself deletes something.
	Destructive bool `json:"destructive"`
	// ChangeID is the change that undoes, or undid, this one.
	ChangeID string `json:"change_id,omitempty"`
	// Later lists newer changes to the same target. Undoing would also take their effect away.
	Later []LaterChange `json:"later,omitempty"`
}

// LaterChange is a newer change to the same target.
type LaterChange struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
}

// undoableOrigins are the changes that stand on their own. The others are steps of something
// larger, which has its own way back.
var undoableOrigins = []string{"user", "self_service", "drift_remediation", "undo"}

// Undo works out how the change can be taken back. Nothing is changed.
func (s *Service) Undo(ctx context.Context, tx pgx.Tx, id string) (*Undo, error) {
	c, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return s.undo(ctx, tx, c)
}

func (s *Service) undo(ctx context.Context, tx pgx.Tx, c *Change) (*Undo, error) {
	no := func(why string) (*Undo, error) { return &Undo{Reason: why}, nil }
	switch {
	case !Terminal(c.Status):
		return no("This change has not finished yet.")
	case slices.Contains([]string{"not_started", "not_executed"}, c.Execution):
		return no("This change was never carried out, so there is nothing to undo.")
	case !slices.Contains(undoableOrigins, c.Origin) || c.EnvironmentID != nil:
		return no("This change is one step of something larger, such as an environment, a failover or a migration. Undo it there.")
	}
	caps, ok := s.Registry.Describe(c.Provider)
	if !ok {
		return no("The provider " + c.Provider + " is not installed any more.")
	}
	op, ok := caps.Operation(c.Operation)
	if !ok {
		return no("The provider does not offer this operation any more.")
	}
	var plan provider.Plan
	if len(c.Plan) == 0 || json.Unmarshal(c.Plan, &plan) != nil {
		return no("There is no plan on record that says what it was like before.")
	}
	if plan.Noop {
		return no("The target was already as requested, so there is nothing to undo.")
	}
	var open string
	err := tx.QueryRow(ctx, `SELECT id FROM change_requests WHERE undoes=$1 AND status NOT IN ('policy_denied','rejected','cancelled','failed','verification_failed','inconclusive','partially_applied')
		ORDER BY created_at DESC LIMIT 1`, c.ID).Scan(&open)
	if err == nil {
		return &Undo{Reason: "This change is already being undone, or was.", ChangeID: open}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	r, ok := caps.ResolveUndo(op, c.Params, plan.Facts)
	if !ok {
		return &Undo{Reason: "This cannot be undone with one click.", ByHand: op.Rollback}, nil
	}
	target, _ := caps.Operation(r.Operation)
	u := &Undo{Available: true, ByHand: op.Rollback, Operation: r.Operation, Title: target.Title, Params: r.Params, Destructive: target.Destructive}
	rows, err := tx.Query(ctx, `SELECT id,title,status FROM change_requests
		WHERE connection_id=$1 AND plan->>'target_ref'=$2 AND id<>$3 AND execution NOT IN ('not_started','not_executed')
		AND coalesce((plan->>'noop')::boolean,false)=false AND (created_at,id)>(SELECT created_at,id FROM change_requests WHERE id=$3)
		ORDER BY created_at DESC LIMIT 20`, c.ConnectionID, plan.TargetRef, c.ID)
	if err != nil {
		return nil, err
	}
	u.Later, err = pgx.CollectRows(rows, pgx.RowToStructByPos[LaterChange])
	return u, err
}

// RequestUndo opens the change that takes another one back. It is planned, checked by policy,
// approved and verified like any other change. Newer changes to the same target stop it unless
// evenIfChanged is set.
func (s *Service) RequestUndo(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, id string, evenIfChanged bool, correlationID string) (*Change, error) {
	// The lock makes two people who undo at once get one undo.
	if err := tx.QueryRow(ctx, `SELECT id FROM change_requests WHERE id=$1 FOR UPDATE`, id).Scan(&id); err != nil {
		return nil, db.NotFound(err)
	}
	c, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	u, err := s.undo(ctx, tx, c)
	if err != nil {
		return nil, err
	}
	if !u.Available {
		msg := u.Reason
		if u.ByHand != "" {
			msg += " By hand: " + u.ByHand
		}
		return nil, &ErrConflict{msg}
	}
	if len(u.Later) > 0 && !evenIfChanged {
		return nil, &ErrConflict{"the same target was changed again since; undoing this would also take that away (" + u.Later[0].Title + ")"}
	}
	r := Request{ConnectionID: c.ConnectionID, Operation: u.Operation, Params: u.Params, Environment: c.Environment,
		Title: "Undo: " + c.Title, Origin: "undo", Undoes: c.ID}
	if c.ProjectID != nil {
		r.ProjectID = *c.ProjectID
	}
	out, _, err := s.Create(ctx, tx, tenantID, cellID, userID, actor, r, correlationID)
	return out, err
}
