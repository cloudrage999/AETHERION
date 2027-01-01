package environment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Upgrade plan actions.
const (
	ActUnchanged = "unchanged" // same operation, parameters, connection and teardown
	ActAdd       = "add"       // new resource, applied in dependency order
	ActUpdate    = "update"    // same underlying object (same teardown), re-applied in place
	ActReplace   = "replace"   // different object: the new one is applied first, then the old one torn down
	ActRemove    = "remove"    // no longer in the blueprint: torn down after the new revision is applied
	ActRetain    = "retain"    // no longer in the blueprint and has no teardown: left in place, reported as an orphan
	ActAdopt     = "adopt"     // no longer in the blueprint, but another resource now owns the same object
)

// PlanStep is one resource-level step of an upgrade or rollback plan.
type PlanStep struct {
	Resource string         `json:"resource"`
	Action   string         `json:"action"`
	Detail   string         `json:"detail,omitempty"`
	From     map[string]any `json:"from,omitempty"`
	To       map[string]any `json:"to,omitempty"`
}

// UpgradePlan is what an upgrade or rollback would do. It is returned by dry runs and stored with
// the revision it produced.
type UpgradePlan struct {
	Kind        string            `json:"kind"`
	FromVersion string            `json:"from_version"`
	ToVersion   string            `json:"to_version"`
	ToBlueprint string            `json:"to_blueprint_id"`
	ToDigest    string            `json:"to_digest"`
	Revision    int               `json:"revision"`
	Steps       []PlanStep        `json:"steps"`
	Changes     int               `json:"changes"`
	Inputs      map[string]any    `json:"inputs"`
	Bindings    map[string]string `json:"bindings"`
}

// UpgradeRequest moves a running environment to another version of the same blueprint, or
// reconfigures it with new inputs. Inputs and bindings are merged over the current ones.
type UpgradeRequest struct {
	BlueprintID string            `json:"blueprint_id,omitempty"`
	Version     string            `json:"version,omitempty"`
	Inputs      map[string]any    `json:"inputs,omitempty"`
	Bindings    map[string]string `json:"bindings,omitempty"`
	Reason      string            `json:"reason,omitempty"`
	DryRun      bool              `json:"dry_run,omitempty"`
}

// Revision is one install, upgrade or rollback of an environment.
type Revision struct {
	Revision         int               `json:"revision"`
	Kind             string            `json:"kind"`
	BlueprintID      string            `json:"blueprint_id"`
	BlueprintVersion string            `json:"blueprint_version"`
	BlueprintDigest  string            `json:"blueprint_digest"`
	Inputs           map[string]any    `json:"inputs"`
	Bindings         map[string]string `json:"bindings"`
	Plan             []PlanStep        `json:"plan"`
	Status           string            `json:"status"`
	Reason           string            `json:"reason"`
	CreatedAt        time.Time         `json:"created_at"`
	FinishedAt       *time.Time        `json:"finished_at,omitempty"`
}

// Upgrade plans (and unless DryRun, starts) an upgrade (CAP-ENV-005 upgrade step). The new
// revision is applied before anything from the old one is removed, every step is an ordinary
// change request, and the previous revision stays available for Rollback.
func (s *Service) Upgrade(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, id string, r UpgradeRequest, requestID string) (*UpgradePlan, *Environment, error) {
	return s.upgrade(ctx, tx, tenantID, cellID, userID, actor, id, r, "upgrade", requestID)
}

// Rollback returns the environment to its last successful revision before the current one
// (CAP-ENV-005 rollback step), with that revision's blueprint version, inputs and bindings.
func (s *Service) Rollback(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, id, reason string, dryRun bool, requestID string) (*UpgradePlan, *Environment, error) {
	var cur int
	if err := tx.QueryRow(ctx, `SELECT revision FROM environments WHERE id=$1 AND tenant_id=$2`, id, tenantID).Scan(&cur); err != nil {
		return nil, nil, db.NotFound(err)
	}
	var target int
	var bpID string
	var inputs map[string]any
	var bindings map[string]string
	err := tx.QueryRow(ctx, `SELECT revision,blueprint_id,inputs,bindings FROM environment_revisions
		WHERE environment_id=$1 AND revision<$2 AND status='succeeded' ORDER BY revision DESC LIMIT 1`, id, cur).Scan(&target, &bpID, &inputs, &bindings)
	if err != nil {
		return nil, nil, conflict("no earlier successful revision to roll back to")
	}
	if reason == "" {
		reason = fmt.Sprintf("rollback to revision %d", target)
	}
	return s.upgrade(ctx, tx, tenantID, cellID, userID, actor, id, UpgradeRequest{BlueprintID: bpID, Inputs: inputs, Bindings: bindings, Reason: reason, DryRun: dryRun}, "rollback", requestID)
}

func (s *Service) upgrade(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, id string, r UpgradeRequest, kind, requestID string) (*UpgradePlan, *Environment, error) {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM environments WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, tenantID); err != nil {
		return nil, nil, err
	}
	e, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, nil, err
	}
	if e.Purpose == "blueprint_test" {
		return nil, nil, conflict("blueprint test environments cannot be upgraded")
	}
	if e.Status != StatusReady && e.Status != StatusFailed {
		return nil, nil, conflict("only ready or failed environments can be upgraded; this one is %s", e.Status)
	}
	if len(r.Reason) > 500 {
		return nil, nil, invalid("reason too long")
	}
	// Resolve the target version of the same blueprint.
	var bp *blueprint.Blueprint
	switch {
	case r.BlueprintID != "":
		if !ids.Valid(r.BlueprintID) {
			return nil, nil, invalid("invalid blueprint_id")
		}
		bp, err = s.Blueprints.Get(ctx, tx, r.BlueprintID)
	case r.Version != "":
		bp, err = s.Blueprints.Resolve(ctx, tx, e.BlueprintName, r.Version)
	default:
		bp, err = s.Blueprints.Get(ctx, tx, e.BlueprintID)
	}
	if err != nil {
		return nil, nil, invalid("target blueprint version not found")
	}
	if bp.Name != e.BlueprintName {
		return nil, nil, invalid("an environment can only move between versions of its own blueprint (%s); %s is a different blueprint", e.BlueprintName, bp.Name)
	}
	if bp.Status != blueprint.StatusPublished && bp.ID != e.BlueprintID {
		return nil, nil, invalid("blueprint %s@%s is %s; only published versions can be installed", bp.Name, bp.Version, bp.Status)
	}
	v, err := s.Blueprints.Verify(ctx, tx, bp.ID)
	if err != nil {
		return nil, nil, err
	}
	if !v.Valid {
		return nil, nil, invalid("blueprint %s@%s failed provenance verification: %s", bp.Name, bp.Version, strings.Join(v.Problems, "; "))
	}
	spec, err := blueprint.FromJSON(bp.Spec)
	if err != nil {
		return nil, nil, err
	}
	// Resources left out at install stay out across upgrades, as long as they remain optional.
	if spec, err = blueprint.Select(spec, e.Excluded); err != nil {
		return nil, nil, invalid("%s@%s: %v", bp.Name, bp.Version, err)
	}
	if c := spec.Constraints.EnvironmentTypes; len(c) > 0 && !slices.Contains(c, e.Type) {
		return nil, nil, invalid("blueprint %s@%s allows environment types %s, not %s", bp.Name, bp.Version, strings.Join(c, ", "), e.Type)
	}
	if spec.Constraints.RequireTTL && e.ExpiresAt == nil {
		return nil, nil, invalid("blueprint %s@%s requires a TTL; extend the environment with one first", bp.Name, bp.Version)
	}
	if m := spec.Constraints.MaxTTLHours; m > 0 && e.ExpiresAt != nil && time.Until(*e.ExpiresAt) > time.Duration(m)*time.Hour {
		return nil, nil, invalid("the environment expires later than %s@%s allows (%dh); shorten its TTL first", bp.Name, bp.Version, m)
	}
	// Inputs: current values for inputs the target still declares, then the requested overrides.
	merged := map[string]any{}
	declared := map[string]bool{}
	for _, in := range spec.Inputs {
		declared[in.Name] = true
	}
	for k, val := range e.Inputs {
		if declared[k] {
			merged[k] = val
		}
	}
	for k, val := range r.Inputs {
		merged[k] = val
	}
	inputs, err := blueprint.ResolveInputs(spec, merged)
	if err != nil {
		return nil, nil, invalid("%v", err)
	}
	bindReq := map[string]string{}
	for _, b := range spec.Bindings {
		if c, ok := e.Bindings[b.Name]; ok {
			bindReq[b.Name] = c
		}
	}
	for k, c := range r.Bindings {
		bindReq[k] = c
	}
	conns, err := s.bindConnections(ctx, tx, spec, bindReq, e.Type)
	if err != nil {
		return nil, nil, err
	}
	if err := s.checkAllocations(ctx, tx, e.ProjectID, conns); err != nil {
		return nil, nil, err
	}
	target, err := s.renderResources(spec, inputs, blueprint.Env{ID: e.ID, Name: e.Name, Type: e.Type}, conns)
	if err != nil {
		return nil, nil, err
	}
	if err := s.checkQuotas(ctx, tx, tenantID, quotaCheck{envType: e.Type, owner: e.Owner, exclude: e.ID, resources: len(target), ttlHours: -1}); err != nil {
		return nil, nil, err
	}
	bindings := map[string]string{}
	for k, c := range conns {
		bindings[k] = c.ID
	}

	plan := &UpgradePlan{Kind: kind, FromVersion: e.BlueprintVersion, ToVersion: bp.Version, ToBlueprint: bp.ID, ToDigest: bp.Digest,
		Revision: e.Revision + 1, Inputs: inputs, Bindings: bindings}
	cur := map[string]*Resource{}
	for i := range e.Resources {
		cur[e.Resources[i].ResourceID] = &e.Resources[i]
	}
	inTarget := map[string]bool{}
	for _, t := range target {
		inTarget[t.res.ID] = true
	}
	tdKey := func(conn string, op *string, params map[string]any) string {
		if op == nil {
			return ""
		}
		return conn + "|" + *op + "|" + canon(params)
	}
	targetTD := map[string]string{}
	for _, t := range target {
		var op *string
		if t.res.Teardown != nil {
			op = &t.res.Teardown.Operation
		}
		if k := tdKey(conns[t.res.Binding].ID, op, t.tdParams); k != "" {
			targetTD[k] = t.res.ID
		}
	}
	desc := func(conn, op string, params map[string]any) map[string]any {
		return map[string]any{"connection_id": conn, "operation": op, "params": params}
	}
	replaced := map[string]string{} // resource id -> ghost id
	for _, t := range target {
		conn := conns[t.res.Binding].ID
		to := desc(conn, t.res.Operation, t.params)
		c, ok := cur[t.res.ID]
		if !ok || c.Retire {
			plan.Steps = append(plan.Steps, PlanStep{Resource: t.res.ID, Action: ActAdd, To: to})
			continue
		}
		from := desc(c.ConnectionID, c.Operation, c.Params)
		var tdOp *string
		if t.res.Teardown != nil {
			tdOp = &t.res.Teardown.Operation
		}
		sameApply := c.ConnectionID == conn && c.Operation == t.res.Operation && canon(c.Params) == canon(t.params)
		sameTD := tdKey(c.ConnectionID, c.TeardownOperation, c.TeardownParams) == tdKey(conn, tdOp, t.tdParams)
		switch {
		case c.Status == ResApplied && sameApply && sameTD:
			plan.Steps = append(plan.Steps, PlanStep{Resource: t.res.ID, Action: ActUnchanged})
		case c.Status != ResApplied:
			plan.Steps = append(plan.Steps, PlanStep{Resource: t.res.ID, Action: ActUpdate, From: from, To: to, Detail: "previous apply did not succeed (" + c.Status + "); applied again"})
		case c.TeardownOperation == nil:
			plan.Steps = append(plan.Steps, PlanStep{Resource: t.res.ID, Action: ActUpdate, From: from, To: to, Detail: "previous version has no teardown; anything it created that the new version does not reuse is left in place"})
		case sameTD:
			plan.Steps = append(plan.Steps, PlanStep{Resource: t.res.ID, Action: ActUpdate, From: from, To: to})
		default:
			ghost := fmt.Sprintf("%s~r%d", t.res.ID, e.Revision)
			replaced[t.res.ID] = ghost
			d := "new object applied first, then the previous one is torn down"
			if owner := targetTD[tdKey(c.ConnectionID, c.TeardownOperation, c.TeardownParams)]; owner != "" {
				d = "new object applied; the previous object is now owned by " + owner + " and is not torn down"
			}
			plan.Steps = append(plan.Steps, PlanStep{Resource: t.res.ID, Action: ActReplace, From: from, To: to, Detail: d})
		}
	}
	for _, c := range e.Resources {
		if inTarget[c.ResourceID] && !c.Retire {
			continue
		}
		if c.Retire && inTarget[c.ResourceID] {
			continue // re-added above
		}
		from := desc(c.ConnectionID, c.Operation, c.Params)
		switch {
		case c.Status != ResApplied && c.Status != ResTeardownFailed:
			plan.Steps = append(plan.Steps, PlanStep{Resource: c.ResourceID, Action: ActRemove, From: from, Detail: "never applied (" + c.Status + "); nothing to tear down"})
		case targetTD[tdKey(c.ConnectionID, c.TeardownOperation, c.TeardownParams)] != "":
			plan.Steps = append(plan.Steps, PlanStep{Resource: c.ResourceID, Action: ActAdopt, From: from,
				Detail: "the same object is now owned by " + targetTD[tdKey(c.ConnectionID, c.TeardownOperation, c.TeardownParams)]})
		case c.TeardownOperation == nil:
			plan.Steps = append(plan.Steps, PlanStep{Resource: c.ResourceID, Action: ActRetain, From: from, Detail: "no teardown step; left in place and reported as an orphan"})
		default:
			plan.Steps = append(plan.Steps, PlanStep{Resource: c.ResourceID, Action: ActRemove, From: from, Detail: "torn down after the new revision is applied"})
		}
	}
	for _, st := range plan.Steps {
		if st.Action != ActUnchanged {
			plan.Changes++
		}
	}
	if plan.Changes == 0 && kind == "upgrade" && bp.ID == e.BlueprintID {
		if r.DryRun {
			return plan, e, nil
		}
		return plan, nil, conflict("nothing to change: the environment already runs %s@%s with these inputs and bindings", bp.Name, bp.Version)
	}
	if r.DryRun {
		return plan, e, nil
	}

	// Apply the plan to the resource rows.
	byTarget := map[string]rendered{}
	for _, t := range target {
		byTarget[t.res.ID] = t
	}
	rewrite := func(deps []string) []string {
		out := make([]string, 0, len(deps))
		for _, d := range deps {
			if g, ok := replaced[d]; ok {
				d = g
			}
			out = append(out, d)
		}
		return out
	}
	insert := func(t rendered) error {
		// A removed row from history may hold the id; move it aside.
		if _, err := tx.Exec(ctx, `UPDATE environment_resources SET resource_id=resource_id||'~'||left(id::text,8)
			WHERE environment_id=$1 AND resource_id=$2 AND (removed_at IS NOT NULL OR retire)`, id, t.res.ID); err != nil {
			return err
		}
		var tdOp *string
		if t.res.Teardown != nil {
			tdOp = &t.res.Teardown.Operation
		}
		deps := t.res.DependsOn
		if deps == nil {
			deps = []string{}
		}
		_, err := tx.Exec(ctx, `INSERT INTO environment_resources(id,tenant_id,cell_id,environment_id,resource_id,position,title,binding,connection_id,operation,params,depends_on,teardown_operation,teardown_params,status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending')`, ids.New(), tenantID, cellID, id, t.res.ID, t.pos, t.res.Title,
			t.res.Binding, conns[t.res.Binding].ID, t.res.Operation, t.params, deps, tdOp, t.tdParams)
		return err
	}
	for _, st := range plan.Steps {
		t, isTarget := byTarget[st.Resource]
		deps := t.res.DependsOn
		if deps == nil {
			deps = []string{}
		}
		switch st.Action {
		case ActAdd:
			if err := insert(t); err != nil {
				return nil, nil, err
			}
		case ActUnchanged:
			if _, err := tx.Exec(ctx, `UPDATE environment_resources SET position=$3,title=$4,binding=$5,depends_on=$6,updated_at=now()
				WHERE environment_id=$1 AND resource_id=$2`, id, st.Resource, t.pos, t.res.Title, t.res.Binding, deps); err != nil {
				return nil, nil, err
			}
		case ActUpdate:
			var tdOp *string
			if t.res.Teardown != nil {
				tdOp = &t.res.Teardown.Operation
			}
			if _, err := tx.Exec(ctx, `UPDATE environment_resources SET position=$3,title=$4,binding=$5,depends_on=$6,connection_id=$7,operation=$8,params=$9,
				teardown_operation=$10,teardown_params=$11,status='pending',change_id=NULL,teardown_change_id=NULL,retire=false,updated_at=now()
				WHERE environment_id=$1 AND resource_id=$2`, id, st.Resource, t.pos, t.res.Title, t.res.Binding, deps, conns[t.res.Binding].ID,
				t.res.Operation, t.params, tdOp, t.tdParams); err != nil {
				return nil, nil, err
			}
		case ActReplace:
			c := cur[st.Resource]
			adopted := targetTD[tdKey(c.ConnectionID, c.TeardownOperation, c.TeardownParams)] != ""
			if _, err := tx.Exec(ctx, `UPDATE environment_resources SET resource_id=$3, retire=true, depends_on=$4,
				status=CASE WHEN $5 THEN 'superseded' ELSE status END, removed_at=CASE WHEN $5 THEN now() END, updated_at=now()
				WHERE environment_id=$1 AND resource_id=$2`, id, st.Resource, replaced[st.Resource], rewrite(c.DependsOn), adopted); err != nil {
				return nil, nil, err
			}
			if err := insert(t); err != nil {
				return nil, nil, err
			}
		case ActRemove, ActRetain, ActAdopt:
			if isTarget {
				continue
			}
			c := cur[st.Resource]
			q := `UPDATE environment_resources SET retire=true, depends_on=$3, updated_at=now(),
				status=CASE WHEN status<>'teardown_failed' THEN status WHEN ` + changeSucceeded + ` THEN 'applied' ELSE 'failed' END,
				teardown_change_id=CASE WHEN status='teardown_failed' THEN NULL ELSE teardown_change_id END,
				removed_at=CASE WHEN status IN ('applied','teardown_failed') OR (status='failed' AND ` + changeMayHaveRun + `) THEN NULL ELSE now() END
				WHERE environment_id=$1 AND resource_id=$2`
			if st.Action == ActAdopt {
				q = `UPDATE environment_resources SET retire=true, depends_on=$3, status='superseded', removed_at=now(), updated_at=now()
					WHERE environment_id=$1 AND resource_id=$2`
			}
			if _, err := tx.Exec(ctx, q, id, st.Resource, rewrite(c.DependsOn)); err != nil {
				return nil, nil, err
			}
		}
	}
	planJSON, _ := json.Marshal(plan.Steps)
	if _, err := tx.Exec(ctx, `INSERT INTO environment_revisions(id,tenant_id,cell_id,environment_id,revision,kind,blueprint_id,inputs,bindings,plan,reason,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12,'')::uuid)`, ids.New(), tenantID, cellID, id, plan.Revision, kind, bp.ID, inputs, bindings, planJSON, r.Reason, userID); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE environments SET blueprint_id=$2, inputs=$3, bindings=$4, revision=$5, error=NULL WHERE id=$1`,
		id, bp.ID, inputs, bindings, plan.Revision); err != nil {
		return nil, nil, err
	}
	note := fmt.Sprintf("%s %s → %s (revision %d)", kind, e.BlueprintVersion, bp.Version, plan.Revision)
	if err := s.setStatus(ctx, tx, tenantID, cellID, id, StatusUpgrading, &note, nil); err != nil {
		return nil, nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment." + kind,
		Target: "environment:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"from_version": e.BlueprintVersion,
			"to_version": bp.Version, "digest": bp.Digest, "key_id": v.KeyID, "revision": plan.Revision, "changes": plan.Changes, "reason": r.Reason}}); err != nil {
		return nil, nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "environment."+kind+"_started", requestID, "", map[string]any{"environment_id": id,
		"revision": plan.Revision, "to_version": bp.Version}); err != nil {
		return nil, nil, err
	}
	if err := s.advance(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, nil, err
	}
	out, err := s.Get(ctx, tx, id)
	return plan, out, err
}

// advanceUpgrade applies the new revision in dependency order, then removes what it replaced in
// reverse dependency order. Nothing is removed until every resource of the new revision is applied.
func (s *Service) advanceUpgrade(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID string, res []resState, byID map[string]*resState,
	setRes func(rid, st, changeCol, changeID string) error, launch func(r *resState, op string, params map[string]any, kind string) (string, error)) error {
	failed, inFlight, allApplied := false, false, true
	for _, r := range res {
		if r.retire {
			continue
		}
		failed = failed || r.status == ResFailed
		inFlight = inFlight || r.status == ResApplying
		allApplied = allApplied && r.status == ResApplied
	}
	if failed {
		for _, r := range res {
			if !r.retire && r.status == ResPending {
				if err := setRes(r.id, ResSkipped, "", ""); err != nil {
					return err
				}
			}
		}
		if inFlight {
			return nil
		}
		return s.settle(ctx, tx, tenantID, cellID, envID, StatusFailed)
	}
	if !allApplied {
		for i := range res {
			r := &res[i]
			if r.retire || r.status != ResPending {
				continue
			}
			ready := true
			for _, d := range r.deps {
				dep, ok := byID[d]
				ready = ready && ok && dep.status == ResApplied
			}
			if !ready {
				continue
			}
			cid, err := launch(r, r.operation, r.params, "apply")
			if err != nil {
				return err
			}
			if err := setRes(r.id, ResApplying, "change_id", cid); err != nil {
				return err
			}
		}
		return nil
	}
	// Removal phase: only retiring rows, in reverse order, dependents first.
	dependents := map[string][]string{}
	blocked, removing := false, false
	for _, r := range res {
		if !r.retire {
			continue
		}
		for _, d := range r.deps {
			dependents[d] = append(dependents[d], r.id)
		}
		blocked = blocked || r.status == ResTeardownFailed
		removing = removing || r.status == ResTearingDown
	}
	gone := func(id string) bool {
		x, ok := byID[id]
		if !ok || x.status == ResTornDown || x.status == ResRetained || x.status == ResSuperseded {
			return true
		}
		// Never applied, so there is nothing to remove.
		return x.retire && (x.status == ResPending || x.status == ResSkipped || (x.status == ResFailed && !x.mayExist))
	}
	if !blocked {
		for progress := true; progress; {
			progress = false
			for i := len(res) - 1; i >= 0; i-- {
				r := &res[i]
				if !r.retire || !r.toRemove() {
					continue
				}
				ok := true
				for _, dep := range dependents[r.id] {
					ok = ok && gone(dep)
				}
				if !ok {
					continue
				}
				if r.tdOp == nil {
					if err := setRes(r.id, ResRetained, "", ""); err != nil {
						return err
					}
					progress = true
					continue
				}
				cid, err := launch(r, *r.tdOp, r.tdParams, "teardown")
				if err != nil {
					return err
				}
				if err := setRes(r.id, ResTearingDown, "teardown_change_id", cid); err != nil {
					return err
				}
				removing = true
			}
		}
	}
	if removing {
		return nil
	}
	if blocked {
		var names []string
		for _, r := range res {
			if r.retire && r.status == ResTeardownFailed {
				names = append(names, r.id)
			}
		}
		msg := "new revision applied, but removing " + strings.Join(names, ", ") + " failed; tear down or roll back to retry"
		if _, err := tx.Exec(ctx, `UPDATE environments SET error=$2 WHERE id=$1`, envID, msg); err != nil {
			return err
		}
		return s.settle(ctx, tx, tenantID, cellID, envID, StatusFailed)
	}
	for _, r := range res {
		if r.retire && !gone(r.id) {
			return nil
		}
	}
	return s.settle(ctx, tx, tenantID, cellID, envID, StatusReady)
}

// Revisions lists an environment's revisions, newest first.
func (s *Service) Revisions(ctx context.Context, tx pgx.Tx, id string) ([]Revision, error) {
	rows, err := tx.Query(ctx, `SELECT r.revision,r.kind,r.blueprint_id,b.version,b.digest,r.inputs,r.bindings,r.plan,r.status,r.reason,r.created_at,r.finished_at
		FROM environment_revisions r JOIN blueprints b ON b.id=r.blueprint_id WHERE r.environment_id=$1 ORDER BY r.revision DESC`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Revision, error) {
		var x Revision
		err := r.Scan(&x.Revision, &x.Kind, &x.BlueprintID, &x.BlueprintVersion, &x.BlueprintDigest, &x.Inputs, &x.Bindings, &x.Plan, &x.Status, &x.Reason, &x.CreatedAt, &x.FinishedAt)
		if x.Plan == nil {
			x.Plan = []PlanStep{}
		}
		return x, err
	})
}

// canon is a stable JSON form for comparing rendered parameters (numbers and key order normalized).
func canon(v map[string]any) string {
	if len(v) == 0 {
		return "{}"
	}
	b, _ := json.Marshal(v)
	var x any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	_ = d.Decode(&x)
	b, _ = json.Marshal(x)
	return string(b)
}
