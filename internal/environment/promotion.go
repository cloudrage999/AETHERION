package environment

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Rule allows promoting environments of one type to another (CAP-ENV-014). Promotion is
// deny-by-default: without a rule, no promotion is possible.
type Rule struct {
	ID                string    `json:"id"`
	FromType          string    `json:"from_type"`
	ToType            string    `json:"to_type"`
	MinReadyMinutes   int       `json:"min_ready_minutes"`
	RequireSameInputs bool      `json:"require_same_inputs"`
	Description       string    `json:"description"`
	CreatedAt         time.Time `json:"created_at"`
}

// CreateRule adds a promotion rule.
func (s *Service) CreateRule(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, r Rule, requestID string) (*Rule, error) {
	if !slices.Contains(blueprint.EnvironmentTypes, r.FromType) || !slices.Contains(blueprint.EnvironmentTypes, r.ToType) {
		return nil, invalid("from_type and to_type must be environment types (%s)", strings.Join(blueprint.EnvironmentTypes, ", "))
	}
	if r.FromType == r.ToType {
		return nil, invalid("from_type and to_type must differ")
	}
	if r.MinReadyMinutes < 0 || r.MinReadyMinutes > 60*24*90 {
		return nil, invalid("min_ready_minutes must be between 0 and 129600")
	}
	if len(r.Description) > 500 {
		return nil, invalid("description too long")
	}
	r.ID = ids.New()
	if err := tx.QueryRow(ctx, `INSERT INTO promotion_rules(id,tenant_id,cell_id,from_type,to_type,min_ready_minutes,require_same_inputs,description,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at`, r.ID, tenantID, cellID, r.FromType, r.ToType, r.MinReadyMinutes, r.RequireSameInputs,
		r.Description, userID).Scan(&r.CreatedAt); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a rule from %s to %s already exists", r.FromType, r.ToType)
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "promotion_rule.create",
		Target: "promotion_rule:" + r.ID, Outcome: "success", RequestID: requestID,
		Payload: map[string]any{"from": r.FromType, "to": r.ToType, "min_ready_minutes": r.MinReadyMinutes, "require_same_inputs": r.RequireSameInputs}}); err != nil {
		return nil, err
	}
	return &r, nil
}

// DeleteRule removes a promotion rule (configuration, audited).
func (s *Service) DeleteRule(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, actor, requestID string) error {
	var from, to string
	if err := tx.QueryRow(ctx, `DELETE FROM promotion_rules WHERE id=$1 RETURNING from_type,to_type`, id).Scan(&from, &to); err != nil {
		return db.NotFound(err)
	}
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "promotion_rule.delete",
		Target: "promotion_rule:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"from": from, "to": to}})
	return err
}

// Rules lists promotion rules.
func (s *Service) Rules(ctx context.Context, tx pgx.Tx) ([]Rule, error) {
	rows, err := tx.Query(ctx, `SELECT id,from_type,to_type,min_ready_minutes,require_same_inputs,description,created_at FROM promotion_rules ORDER BY from_type,to_type`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Rule, error) {
		var x Rule
		err := r.Scan(&x.ID, &x.FromType, &x.ToType, &x.MinReadyMinutes, &x.RequireSameInputs, &x.Description, &x.CreatedAt)
		return x, err
	})
}

// PromoteRequest describes the target of a promotion.
type PromoteRequest struct {
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	Inputs   map[string]any    `json:"inputs,omitempty"`   // overrides of the source inputs
	Bindings map[string]string `json:"bindings,omitempty"` // overrides of the source bindings
	TTLHours int               `json:"ttl_hours,omitempty"`
	Owner    string            `json:"owner,omitempty"`
}

// Promote installs the source environment's exact blueprint version (same signed digest) as a new
// environment of another type, if a rule allows it. The new environment goes through the change
// pipeline like any other, so production policy and approvals still apply.
func (s *Service) Promote(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, sourceID string, r PromoteRequest, requestID string) (*Environment, error) {
	src, err := s.Get(ctx, tx, sourceID)
	if err != nil {
		return nil, err
	}
	if src.Purpose == "blueprint_test" {
		return nil, conflict("blueprint test environments cannot be promoted")
	}
	if src.Status != StatusReady {
		return nil, conflict("only ready environments can be promoted; %s is %s", src.Name, src.Status)
	}
	var rule Rule
	err = tx.QueryRow(ctx, `SELECT id,min_ready_minutes,require_same_inputs FROM promotion_rules WHERE from_type=$1 AND to_type=$2`, src.Type, r.Type).
		Scan(&rule.ID, &rule.MinReadyMinutes, &rule.RequireSameInputs)
	if err != nil {
		return nil, &change.ErrForbidden{Msg: fmt.Sprintf("no promotion rule allows %s → %s (promotion is deny-by-default)", src.Type, r.Type)}
	}
	if rule.MinReadyMinutes > 0 {
		if src.ReadyAt == nil || time.Since(*src.ReadyAt) < time.Duration(rule.MinReadyMinutes)*time.Minute {
			return nil, conflict("%s must be ready for at least %d minutes before promotion to %s", src.Name, rule.MinReadyMinutes, r.Type)
		}
	}
	if rule.RequireSameInputs && len(r.Inputs) > 0 {
		return nil, invalid("the %s → %s rule requires identical inputs; remove the overrides", src.Type, r.Type)
	}
	inputs := map[string]any{}
	for k, v := range src.Inputs {
		inputs[k] = v
	}
	for k, v := range r.Inputs {
		inputs[k] = v
	}
	bindings := map[string]string{}
	for k, v := range src.Bindings {
		bindings[k] = v
	}
	for k, v := range r.Bindings {
		bindings[k] = v
	}
	project := ""
	if src.ProjectID != nil {
		project = *src.ProjectID
	}
	env, err := s.Create(ctx, tx, tenantID, cellID, userID, actor, Request{Name: r.Name, Type: r.Type, BlueprintID: src.BlueprintID, Inputs: inputs,
		Bindings: bindings, TTLHours: r.TTLHours, ProjectID: project, Owner: r.Owner, Exclude: src.Excluded, promotedFrom: src.ID}, requestID)
	if err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.promote",
		Target: "environment:" + env.ID, Outcome: "success", RequestID: requestID, Payload: map[string]any{"from_environment": src.ID, "from_type": src.Type,
			"to_type": r.Type, "rule_id": rule.ID, "blueprint_digest": src.BlueprintDigest}}); err != nil {
		return nil, err
	}
	return env, nil
}

// Orphan is a resource that may outlive its environment (CAP-ENV-015).
type Orphan struct {
	Kind            string     `json:"kind"` // retained | teardown_failed | failed_apply | still_observed | expired
	EnvironmentID   string     `json:"environment_id"`
	EnvironmentName string     `json:"environment_name"`
	EnvironmentType string     `json:"environment_type"`
	Status          string     `json:"environment_status"`
	ResourceID      string     `json:"resource_id,omitempty"`
	Operation       string     `json:"operation,omitempty"`
	ConnectionName  string     `json:"connection_name,omitempty"`
	EntityID        *string    `json:"entity_id,omitempty"`
	EntityName      *string    `json:"entity_name,omitempty"`
	ObservedAt      *time.Time `json:"observed_at,omitempty"`
	Detail          string     `json:"detail"`
}

// Orphans finds resources that environments created and may have left behind:
//   - retained: no teardown step was declared, so teardown deliberately kept it;
//   - teardown_failed: removal failed or was rejected and the resource is still applied;
//   - failed_apply: a failed apply may have left something behind (environments torn down before this was handled);
//   - still_observed: removal was verified, but later discovery saw the target again (drift or re-creation);
//   - expired: the TTL passed but the environment is not torn down (e.g. waiting on approval or failed).
func (s *Service) Orphans(ctx context.Context, tx pgx.Tx) ([]Orphan, error) {
	out := []Orphan{}
	rows, err := tx.Query(ctx, `SELECT r.status,e.id,e.name,e.type,e.status,r.resource_id,r.operation,cn.name
		FROM environment_resources r JOIN environments e ON e.id=r.environment_id JOIN connections cn ON cn.id=r.connection_id
		WHERE (r.status='retained') OR (r.status IN ('teardown_failed','applied') AND e.status='teardown_failed')
			OR (r.status='failed' AND e.status='torn_down' AND `+changeMayHaveRun+`)
		ORDER BY e.created_at DESC, r.position`)
	if err != nil {
		return nil, err
	}
	res, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Orphan, error) {
		var o Orphan
		var st string
		err := r.Scan(&st, &o.EnvironmentID, &o.EnvironmentName, &o.EnvironmentType, &o.Status, &o.ResourceID, &o.Operation, &o.ConnectionName)
		if st == ResFailed {
			o.Kind, o.Detail = "failed_apply", "applying this resource did not succeed, and the environment was torn down without removing what it may have left"
		} else if st == ResRetained {
			o.Kind, o.Detail = "retained", "the blueprint declares no teardown for this resource, so teardown kept it"
		} else {
			o.Kind, o.Detail = "teardown_failed", "teardown did not complete; the resource is still applied"
		}
		return o, err
	})
	if err != nil {
		return nil, err
	}
	out = append(out, res...)

	rows, err = tx.Query(ctx, `SELECT e.id,e.name,e.type,e.status,r.resource_id,r.operation,cn.name,en.id,en.name,en.last_seen
		FROM environment_resources r JOIN environments e ON e.id=r.environment_id JOIN connections cn ON cn.id=r.connection_id
		JOIN change_requests c ON c.id=r.teardown_change_id JOIN entities en ON en.id=c.target_entity_id
		WHERE r.status='torn_down' AND en.lifecycle_state<>'missing' AND en.last_seen > c.updated_at
		ORDER BY en.last_seen DESC`)
	if err != nil {
		return nil, err
	}
	res, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Orphan, error) {
		o := Orphan{Kind: "still_observed", Detail: "teardown was verified, but discovery has seen the target again since"}
		err := r.Scan(&o.EnvironmentID, &o.EnvironmentName, &o.EnvironmentType, &o.Status, &o.ResourceID, &o.Operation, &o.ConnectionName,
			&o.EntityID, &o.EntityName, &o.ObservedAt)
		return o, err
	})
	if err != nil {
		return nil, err
	}
	out = append(out, res...)

	rows, err = tx.Query(ctx, `SELECT id,name,type,status,expires_at FROM environments
		WHERE expires_at < now() - interval '15 minutes' AND status IN ('ready','failed','tearing_down','teardown_failed') ORDER BY expires_at`)
	if err != nil {
		return nil, err
	}
	res, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Orphan, error) {
		o := Orphan{Kind: "expired"}
		var exp time.Time
		err := r.Scan(&o.EnvironmentID, &o.EnvironmentName, &o.EnvironmentType, &o.Status, &exp)
		o.Detail = fmt.Sprintf("TTL expired %s ago but the environment is %s", time.Since(exp).Round(time.Minute), o.Status)
		return o, err
	})
	if err != nil {
		return nil, err
	}
	return append(out, res...), nil
}
