package environment

// Change rehearsal (CAP-NEX-012): before an environment is upgraded, the same upgrade runs on a
// throwaway copy. The copy is installed from the environment's current blueprint version and
// inputs, upgraded to the target exactly as the real upgrade would be, and torn down. The
// rehearsal passes only when install, upgrade and teardown all succeed. The source environment
// is never touched.
//
// A blueprint supports rehearsal when a copy's resources are separate objects from the source's:
// every resource either binds a different connection or renders different parameters (usually
// by naming objects after ${env.short_id}). A copy that would act on the source's objects is
// refused before anything runs.

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// RehearsalRequest names the upgrade to rehearse and, optionally, where the copy runs.
type RehearsalRequest struct {
	BlueprintID string            `json:"blueprint_id,omitempty"`
	Version     string            `json:"version,omitempty"`
	Inputs      map[string]any    `json:"inputs,omitempty"`
	Bindings    map[string]string `json:"bindings,omitempty"` // copy bindings over the source's
	Type        string            `json:"type,omitempty"`     // copy type; defaults to the source's unless production or DR
}

// Rehearsal is one rehearsal run.
type Rehearsal struct {
	ID            string           `json:"id"`
	EnvironmentID string           `json:"environment_id"`
	CopyID        *string          `json:"copy_environment_id,omitempty"`
	CopyName      *string          `json:"copy_environment_name,omitempty"`
	Status        string           `json:"status"` // running | passed | failed
	Stage         string           `json:"stage"`  // installing | upgrading | tearing_down | done
	Request       RehearsalRequest `json:"request"`
	Plan          *UpgradePlan     `json:"plan,omitempty"`
	Installed     *bool            `json:"installed,omitempty"`
	Upgraded      *bool            `json:"upgraded,omitempty"`
	TornDown      *bool            `json:"torn_down,omitempty"`
	Error         *string          `json:"error,omitempty"`
	EvidenceID    *string          `json:"evidence_id,omitempty"`
	CreatedBy     string           `json:"created_by"`
	CreatedAt     time.Time        `json:"created_at"`
	FinishedAt    *time.Time       `json:"finished_at,omitempty"`
}

// StartRehearsal previews the upgrade on the source (refusing one that changes nothing),
// installs a copy and starts the rehearsal.
func (s *Service) StartRehearsal(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, sourceID string, r RehearsalRequest, requestID string) (*Rehearsal, error) {
	if !ids.Valid(sourceID) {
		return nil, invalid("invalid environment id")
	}
	src, err := s.Get(ctx, tx, sourceID)
	if err != nil {
		return nil, err
	}
	if src.Purpose != "standard" {
		return nil, invalid("only standard environments can be rehearsed")
	}
	if src.Status != StatusReady {
		return nil, conflict("only ready environments can be rehearsed; this one is %s", src.Status)
	}
	var running string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM environment_rehearsals WHERE environment_id=$1 AND status='running'`, sourceID).Scan(&running); err == nil {
		return nil, conflict("rehearsal %s is already running for this environment", running)
	}
	// What the real upgrade would do; this also validates the target.
	plan, _, err := s.upgrade(ctx, tx, tenantID, cellID, userID, actor, sourceID, UpgradeRequest{BlueprintID: r.BlueprintID, Version: r.Version,
		Inputs: r.Inputs, DryRun: true}, "upgrade", requestID)
	if err != nil {
		return nil, err
	}
	if plan.Changes == 0 {
		return nil, conflict("the upgrade changes nothing; there is nothing to rehearse")
	}
	bp, err := s.Blueprints.Get(ctx, tx, src.BlueprintID)
	if err != nil {
		return nil, err
	}
	spec, err := blueprint.FromJSON(bp.Spec)
	if err != nil {
		return nil, err
	}
	typ := r.Type
	if typ == "" && src.Type != "production" && src.Type != "dr" {
		typ = src.Type
	}
	allowed := spec.Constraints.EnvironmentTypes
	if len(allowed) == 0 {
		allowed = blueprint.EnvironmentTypes
	}
	if typ == "" {
		for _, t := range []string{"test", "staging", "preview", "sandbox", "development", "performance"} {
			if slices.Contains(allowed, t) {
				typ = t
				break
			}
		}
	}
	if typ == "" || typ == "production" || typ == "dr" {
		return nil, invalid("blueprint %s does not support rehearsal: copies run in non-production environments and it allows only %s", bp.Name, strings.Join(allowed, ", "))
	}
	if !slices.Contains(allowed, typ) {
		return nil, invalid("blueprint %s does not allow %s environments", bp.Name, typ)
	}
	bindings := map[string]string{}
	for k, v := range src.Bindings {
		bindings[k] = v
	}
	for k, v := range r.Bindings {
		bindings[k] = v
	}
	ttl := 4
	if m := spec.Constraints.MaxTTLHours; m > 0 && m < ttl {
		ttl = m
	}
	id := ids.New()
	name := "rh-" + strings.ReplaceAll(id, "-", "")[24:]
	cp, err := s.Create(ctx, tx, tenantID, cellID, userID, actor, Request{Name: name, Type: typ, BlueprintID: src.BlueprintID, Inputs: src.Inputs,
		Bindings: bindings, TTLHours: ttl, ProjectID: deref(src.ProjectID), Exclude: src.Excluded, rehearsal: true}, requestID)
	if err != nil {
		return nil, err
	}
	if err := s.separate(ctx, tx, sourceID, cp.ID); err != nil {
		return nil, err
	}
	rj, _ := json.Marshal(r)
	pj, _ := json.Marshal(plan)
	if _, err := tx.Exec(ctx, `INSERT INTO environment_rehearsals (id, tenant_id, cell_id, environment_id, copy_id, request, plan, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, id, tenantID, cellID, sourceID, cp.ID, rj, pj, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.rehearsal_started",
		Target: "environment:" + sourceID, Outcome: "success", RequestID: requestID, Payload: map[string]any{"rehearsal_id": id, "copy_id": cp.ID,
			"from_version": plan.FromVersion, "to_version": plan.ToVersion, "changes": plan.Changes}}); err != nil {
		return nil, err
	}
	// The copy may already have settled inside Create.
	if cp, err = s.Get(ctx, tx, cp.ID); err != nil {
		return nil, err
	}
	if cp.Status == StatusReady || cp.Status == StatusFailed {
		if err := s.onRehearsalSettled(ctx, tx, tenantID, cellID, cp.ID, cp.Status); err != nil {
			return nil, err
		}
	}
	return s.Rehearsal(ctx, tx, id)
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// separate refuses a copy whose resources would act on the source's objects.
func (s *Service) separate(ctx context.Context, tx pgx.Tx, sourceID, copyID string) error {
	rows, err := tx.Query(ctx, `SELECT c.resource_id, s.resource_id, c.params, s.params FROM environment_resources c
		JOIN environment_resources s ON s.environment_id=$1 AND s.connection_id=c.connection_id AND s.operation=c.operation AND s.removed_at IS NULL
		WHERE c.environment_id=$2 AND c.removed_at IS NULL`, sourceID, copyID)
	if err != nil {
		return err
	}
	type pair struct {
		c, s   string
		cp, sp map[string]any
	}
	var same []string
	ps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pair, error) {
		var p pair
		err := r.Scan(&p.c, &p.s, &p.cp, &p.sp)
		return p, err
	})
	if err != nil {
		return err
	}
	for _, p := range ps {
		if reflect.DeepEqual(p.cp, p.sp) {
			same = append(same, p.c)
		}
	}
	if len(same) > 0 {
		slices.Sort(same)
		return invalid("blueprint does not support rehearsal on these connections: resource(s) %s would act on the source environment's own objects; name them after ${env.short_id} or bind the copy to other connections",
			strings.Join(slices.Compact(same), ", "))
	}
	return nil
}

// onRehearsalSettled drives a rehearsal when its copy reaches a resting status.
func (s *Service) onRehearsalSettled(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error {
	var id, sourceID, stage string
	var rj []byte
	err := tx.QueryRow(ctx, `SELECT id::text, environment_id::text, stage, request FROM environment_rehearsals WHERE copy_id=$1 AND status='running' FOR UPDATE`, envID).
		Scan(&id, &sourceID, &stage, &rj)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var req RehearsalRequest
	_ = json.Unmarshal(rj, &req)
	teardown := func(msg *string) error {
		if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET stage='tearing_down', error=COALESCE(error,$2) WHERE id=$1`, id, msg); err != nil {
			return err
		}
		_, err := s.Teardown(ctx, tx, tenantID, cellID, envID, "system:rehearsal", "system", "rehearsal finished", "rehearsal:"+id)
		return err
	}
	envError := func() *string {
		var e *string
		_ = tx.QueryRow(ctx, `SELECT error FROM environments WHERE id=$1`, envID).Scan(&e)
		return e
	}
	switch {
	case stage == "installing" && to == StatusReady:
		if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET installed=true, stage='upgrading' WHERE id=$1`, id); err != nil {
			return err
		}
		// The copy's upgrade must not reach the source's objects either; a refusal fails the
		// rehearsal without undoing the copy's settlement.
		sp, err := tx.Begin(ctx)
		if err != nil {
			return err
		}
		var copyPlan *UpgradePlan
		if copyPlan, _, err = s.upgrade(ctx, sp, tenantID, cellID, "", "system:rehearsal", envID, UpgradeRequest{BlueprintID: req.BlueprintID, Version: req.Version,
			Inputs: req.Inputs, Reason: "rehearsal " + id}, "upgrade", "rehearsal:"+id); err == nil {
			err = s.separate(ctx, sp, sourceID, envID)
		}
		if err != nil {
			_ = sp.Rollback(ctx)
			msg := "copy upgrade refused: " + err.Error()
			if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET upgraded=false WHERE id=$1`, id); err != nil {
				return err
			}
			return teardown(&msg)
		}
		pj, _ := json.Marshal(copyPlan)
		if _, err := sp.Exec(ctx, `UPDATE environment_rehearsals SET plan=$2 WHERE id=$1`, id, pj); err != nil {
			_ = sp.Rollback(ctx)
			return err
		}
		return sp.Commit(ctx)
	case stage == "installing" && to == StatusFailed:
		if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET installed=false WHERE id=$1`, id); err != nil {
			return err
		}
		msg := "copy install failed"
		if e := envError(); e != nil {
			msg += ": " + *e
		}
		return teardown(&msg)
	case stage == "upgrading" && (to == StatusReady || to == StatusFailed):
		ok := to == StatusReady
		if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET upgraded=$2 WHERE id=$1`, id, ok); err != nil {
			return err
		}
		var msg *string
		if !ok {
			m := "upgrade failed on the copy"
			if e := envError(); e != nil {
				m += ": " + *e
			}
			msg = &m
		}
		return teardown(msg)
	case stage == "tearing_down" && (to == StatusTornDown || to == StatusTeardownFailed):
		var upgraded *bool
		if err := tx.QueryRow(ctx, `SELECT upgraded FROM environment_rehearsals WHERE id=$1`, id).Scan(&upgraded); err != nil {
			return err
		}
		status := "failed"
		var msg *string
		if to == StatusTeardownFailed {
			m := "the copy's teardown did not complete; resources may be left behind (see orphans)"
			msg = &m
		} else if upgraded != nil && *upgraded {
			status = "passed"
		}
		return s.finishRehearsal(ctx, tx, tenantID, cellID, id, sourceID, status, to == StatusTornDown, msg)
	}
	return nil
}

func (s *Service) finishRehearsal(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, sourceID, status string, tornDown bool, msg *string) error {
	if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET status=$2, stage='done', torn_down=$3, error=COALESCE(error,$4), finished_at=now() WHERE id=$1`,
		id, status, tornDown, msg); err != nil {
		return err
	}
	rh, err := s.Rehearsal(ctx, tx, id)
	if err != nil {
		return err
	}
	b := &evidence.Bundle{Subject: "environment:" + sourceID, Kind: "environment_rehearsal", CreatedAt: time.Now().UTC(),
		Summary: map[string]any{"rehearsal_id": id, "status": status, "copy_id": rh.CopyID}}
	for _, part := range []struct {
		n string
		v any
	}{{"rehearsal", rh}} {
		it, err := evidence.NewItem(part.n, part.v)
		if err != nil {
			return err
		}
		b.Items = append(b.Items, it)
	}
	if rh.CopyID != nil {
		var ev *string
		_ = tx.QueryRow(ctx, `SELECT evidence_id::text FROM environments WHERE id=$1`, *rh.CopyID).Scan(&ev)
		if ev != nil {
			if it, err := evidence.NewItem("copy_environment_evidence", map[string]any{"evidence_id": *ev}); err == nil {
				b.Items = append(b.Items, it)
			}
		}
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE environment_rehearsals SET evidence_id=$2 WHERE id=$1`, id, rec.ID); err != nil {
		return err
	}
	outcome := "success"
	if status != "passed" {
		outcome = "failure"
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "environment.rehearsal_" + status,
		Target: "environment:" + sourceID, Outcome: outcome, Payload: map[string]any{"rehearsal_id": id, "evidence_id": rec.ID, "error": msg}}); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, tenantID, cellID, "environment.rehearsal_finished", id, "", map[string]any{"rehearsal_id": id, "environment_id": sourceID, "status": status})
	return err
}

const rehearsalCols = `r.id::text, r.environment_id::text, r.copy_id::text, c.name, r.status, r.stage, r.request, r.plan, r.installed, r.upgraded, r.torn_down,
	r.error, r.evidence_id::text, r.created_by, r.created_at, r.finished_at`
const rehearsalFrom = ` FROM environment_rehearsals r LEFT JOIN environments c ON c.id=r.copy_id`

func scanRehearsal(row pgx.CollectableRow) (Rehearsal, error) {
	var x Rehearsal
	var rj, pj []byte
	err := row.Scan(&x.ID, &x.EnvironmentID, &x.CopyID, &x.CopyName, &x.Status, &x.Stage, &rj, &pj, &x.Installed, &x.Upgraded, &x.TornDown,
		&x.Error, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt, &x.FinishedAt)
	if err != nil {
		return x, err
	}
	_ = json.Unmarshal(rj, &x.Request)
	if len(pj) > 0 && string(pj) != "null" {
		x.Plan = &UpgradePlan{}
		_ = json.Unmarshal(pj, x.Plan)
	}
	return x, nil
}

// Rehearsal loads one rehearsal.
func (s *Service) Rehearsal(ctx context.Context, tx pgx.Tx, id string) (*Rehearsal, error) {
	if !ids.Valid(id) {
		return nil, invalid("invalid rehearsal id")
	}
	rows, err := tx.Query(ctx, `SELECT `+rehearsalCols+rehearsalFrom+` WHERE r.id=$1`, id)
	if err != nil {
		return nil, err
	}
	x, err := pgx.CollectExactlyOneRow(rows, scanRehearsal)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, db.ErrNotFound
	}
	return &x, err
}

// Rehearsals lists an environment's rehearsals, newest first.
func (s *Service) Rehearsals(ctx context.Context, tx pgx.Tx, envID string, before string) ([]Rehearsal, error) {
	if !ids.Valid(envID) {
		return nil, invalid("invalid environment id")
	}
	rows, err := tx.Query(ctx, `SELECT `+rehearsalCols+rehearsalFrom+` WHERE r.environment_id=$1 AND ($2='' OR (r.created_at,r.id) < (SELECT created_at,id FROM environment_rehearsals WHERE id=nullif($2,'')::uuid)) ORDER BY r.created_at DESC, r.id DESC LIMIT 50`, envID, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanRehearsal)
	if out == nil {
		out = []Rehearsal{}
	}
	return out, err
}
