package environment

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// BlueprintTest is one run of the test harness (CAP-ENV-003): install a blueprint version into
// an ephemeral environment through the change pipeline, then tear it down with verification.
// It passes only when both succeed.
type BlueprintTest struct {
	ID              string     `json:"id"`
	BlueprintID     string     `json:"blueprint_id"`
	EnvironmentID   *string    `json:"environment_id,omitempty"`
	EnvironmentName *string    `json:"environment_name,omitempty"`
	Status          string     `json:"status"`
	Stage           string     `json:"stage"`
	Applied         *bool      `json:"applied,omitempty"`
	TornDown        *bool      `json:"torn_down,omitempty"`
	Error           *string    `json:"error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

// TestRequest starts a blueprint test.
type TestRequest struct {
	Type     string            `json:"type,omitempty"`
	Inputs   map[string]any    `json:"inputs,omitempty"`
	Bindings map[string]string `json:"bindings"`
}

// StartTest installs the blueprint (draft or published) into a one-hour ephemeral environment.
func (s *Service) StartTest(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, blueprintID string, r TestRequest, requestID string) (*BlueprintTest, error) {
	if !ids.Valid(blueprintID) {
		return nil, invalid("invalid blueprint id")
	}
	bp, err := s.Blueprints.Get(ctx, tx, blueprintID)
	if err != nil {
		return nil, err
	}
	if bp.Status == blueprint.StatusRetired {
		return nil, invalid("retired blueprints cannot be tested")
	}
	spec, err := blueprint.FromJSON(bp.Spec)
	if err != nil {
		return nil, err
	}
	allowed := spec.Constraints.EnvironmentTypes
	if len(allowed) == 0 {
		allowed = blueprint.EnvironmentTypes
	}
	typ := r.Type
	if typ == "" {
		for _, t := range []string{"sandbox", "test", "preview", "development", "performance", "staging"} {
			if slices.Contains(allowed, t) {
				typ = t
				break
			}
		}
	}
	if typ == "" || typ == "production" || typ == "dr" {
		return nil, invalid("blueprint tests run in non-production environments; %s allows only %s", bp.Name, strings.Join(allowed, ", "))
	}
	ttl := 1
	if m := spec.Constraints.MaxTTLHours; m > 0 && m < ttl {
		ttl = m
	}
	testID := ids.New()
	name := "bpt-" + strings.ReplaceAll(testID, "-", "")[24:]
	env, err := s.Create(ctx, tx, tenantID, cellID, userID, actor, Request{Name: name, Type: typ, BlueprintID: bp.ID, Inputs: r.Inputs,
		Bindings: r.Bindings, TTLHours: ttl, testOf: true}, requestID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO blueprint_tests(id,tenant_id,cell_id,blueprint_id,environment_id,created_by) VALUES ($1,$2,$3,$4,$5,$6)`,
		testID, tenantID, cellID, bp.ID, env.ID, userID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "blueprint.test_started",
		Target: "blueprint:" + bp.ID, Outcome: "success", RequestID: requestID, Payload: map[string]any{"test_id": testID, "environment_id": env.ID,
			"version": bp.Version, "status": bp.Status, "type": typ}}); err != nil {
		return nil, err
	}
	// The environment may already have settled inside Create (e.g. nothing to apply).
	return s.Test(ctx, tx, testID)
}

// onTestSettled drives a running test when its environment reaches a resting status.
func (s *Service) onTestSettled(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, to string) error {
	var testID, bpID string
	err := tx.QueryRow(ctx, `SELECT id,blueprint_id FROM blueprint_tests WHERE environment_id=$1 AND status='running' FOR UPDATE`, envID).Scan(&testID, &bpID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	finish := func(status string, tornDown bool, msg *string) error {
		if _, err := tx.Exec(ctx, `UPDATE blueprint_tests SET status=$2, stage='done', torn_down=$3, error=COALESCE(error,$4), finished_at=now() WHERE id=$1`,
			testID, status, tornDown, msg); err != nil {
			return err
		}
		outcome := "success"
		if status != "passed" {
			outcome = "failure"
		}
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "blueprint.test_" + status,
			Target: "blueprint:" + bpID, Outcome: outcome, Payload: map[string]any{"test_id": testID, "environment_id": envID}}); err != nil {
			return err
		}
		_, err := events.Publish(ctx, tx, tenantID, cellID, "blueprint.test_finished", testID, "", map[string]any{"test_id": testID, "blueprint_id": bpID, "status": status})
		return err
	}
	switch to {
	case StatusReady, StatusFailed:
		applied := to == StatusReady
		var envErr *string
		if !applied {
			_ = tx.QueryRow(ctx, `SELECT error FROM environments WHERE id=$1`, envID).Scan(&envErr)
		}
		if _, err := tx.Exec(ctx, `UPDATE blueprint_tests SET stage='tearing_down', applied=$2, error=$3 WHERE id=$1`, testID, applied, envErr); err != nil {
			return err
		}
		_, err := s.Teardown(ctx, tx, tenantID, cellID, envID, "system:blueprint-test", "system", "blueprint test finished", "blueprint-test:"+testID)
		return err
	case StatusTornDown:
		var applied *bool
		if err := tx.QueryRow(ctx, `SELECT applied FROM blueprint_tests WHERE id=$1`, testID).Scan(&applied); err != nil {
			return err
		}
		if applied != nil && *applied {
			return finish("passed", true, nil)
		}
		return finish("failed", true, nil)
	case StatusTeardownFailed:
		msg := "teardown did not complete; resources may be left behind (see orphans)"
		return finish("failed", false, &msg)
	}
	return nil
}

const testCols = `t.id,t.blueprint_id,t.environment_id,e.name,t.status,t.stage,t.applied,t.torn_down,t.error,t.created_at,t.finished_at`

func scanTest(r pgx.Row) (*BlueprintTest, error) {
	x := &BlueprintTest{}
	return x, r.Scan(&x.ID, &x.BlueprintID, &x.EnvironmentID, &x.EnvironmentName, &x.Status, &x.Stage, &x.Applied, &x.TornDown, &x.Error, &x.CreatedAt, &x.FinishedAt)
}

// Test loads one test run.
func (s *Service) Test(ctx context.Context, tx pgx.Tx, id string) (*BlueprintTest, error) {
	return scanTest(tx.QueryRow(ctx, `SELECT `+testCols+` FROM blueprint_tests t LEFT JOIN environments e ON e.id=t.environment_id WHERE t.id=$1`, id))
}

// Tests lists test runs for a blueprint version, newest first.
func (s *Service) Tests(ctx context.Context, tx pgx.Tx, blueprintID string, before string) ([]BlueprintTest, error) {
	rows, err := tx.Query(ctx, `SELECT `+testCols+` FROM blueprint_tests t LEFT JOIN environments e ON e.id=t.environment_id
		WHERE t.blueprint_id=$1 AND ($2='' OR (t.created_at,t.id) < (SELECT created_at,id FROM blueprint_tests WHERE id=nullif($2,'')::uuid)) ORDER BY t.created_at DESC, t.id DESC LIMIT 50`, blueprintID, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BlueprintTest{}
	for rows.Next() {
		x, err := scanTest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}
