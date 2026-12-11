package nexus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// RESILIENCE LAB scenario library (CAP-NEX-028). Scenarios are saved what-if requests; a run
// evaluates one against the live graph and adds a cascade: the failure spreading in waves.

// Wave is one step of a cascade: entities that fail because the previous wave failed.
type Wave struct {
	Step     int      `json:"step"`
	Down     []string `json:"down"`
	Degraded []string `json:"degraded"` // any effect short of down: degraded, at_risk, needs_capacity
}

// Cascade groups the affected entities by how many hops they are from the initial failure.
func Cascade(r *WhatIfResult) []Wave {
	byStep := map[int]*Wave{0: {Step: 0, Down: []string{}, Degraded: []string{}}}
	for _, f := range r.Failed {
		byStep[0].Down = append(byStep[0].Down, f.Name)
	}
	for _, a := range r.Affected {
		w := byStep[a.Depth]
		if w == nil {
			w = &Wave{Step: a.Depth, Down: []string{}, Degraded: []string{}}
			byStep[a.Depth] = w
		}
		if a.Effect == "down" {
			w.Down = append(w.Down, a.Name)
		} else {
			w.Degraded = append(w.Degraded, a.Name)
		}
	}
	out := make([]Wave, 0, len(byStep))
	for _, w := range byStep {
		sort.Strings(w.Down)
		sort.Strings(w.Degraded)
		out = append(out, *w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Step < out[j].Step })
	return out
}

// Scenario is a saved scenario.
type Scenario struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Request     WhatIfRequest `json:"request"`
	CreatedBy   string        `json:"created_by"`
	CreatedAt   time.Time     `json:"created_at"`
	LastRun     *ScenarioRun  `json:"last_run,omitempty"`
}

// ScenarioRun is one evaluation.
type ScenarioRun struct {
	ID        string        `json:"id"`
	Summary   string        `json:"summary"`
	Result    *WhatIfResult `json:"result,omitempty"`
	Cascade   []Wave        `json:"cascade,omitempty"`
	Changes   []string      `json:"changes_since_previous,omitempty"`
	RunBy     string        `json:"run_by"`
	CreatedAt time.Time     `json:"created_at"`
}

var scenarioNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// ErrNotFound means the scenario does not exist.
var ErrNotFound = errors.New("not found")

// SaveScenario validates the request by running it once, then stores it.
func SaveScenario(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, name, description string, req WhatIfRequest) (*Scenario, error) {
	if !scenarioNameRe.MatchString(name) {
		return nil, fmt.Errorf("%w: name must be 2-63 lowercase letters, digits or dashes", ErrScenario)
	}
	if len(description) > 2000 {
		return nil, fmt.Errorf("%w: description is too long", ErrScenario)
	}
	if _, err := WhatIf(ctx, tx, req); err != nil {
		return nil, err
	}
	sc := &Scenario{ID: ids.New(), Name: name, Description: description, Request: req, CreatedBy: actor, CreatedAt: time.Now().UTC()}
	if _, err := tx.Exec(ctx, `INSERT INTO resilience_scenarios(id,tenant_id,cell_id,name,description,request,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		sc.ID, tenantID, cellID, name, description, req, actor); err != nil {
		if isUnique(err) {
			return nil, fmt.Errorf("%w: a scenario named %q exists", ErrScenario, name)
		}
		return nil, err
	}
	return sc, nil
}

func isUnique(err error) bool {
	type coder interface{ SQLState() string }
	var c coder
	return errors.As(err, &c) && c.SQLState() == "23505"
}

// Scenarios lists saved scenarios with their latest run summary.
func Scenarios(ctx context.Context, tx pgx.Tx) ([]Scenario, error) {
	rows, err := tx.Query(ctx, `
		SELECT s.id,s.name,s.description,s.request,s.created_by,s.created_at,r.id,r.summary,r.run_by,r.created_at
		  FROM resilience_scenarios s
		  LEFT JOIN LATERAL (SELECT id,summary,run_by,created_at FROM resilience_runs WHERE scenario_id=s.id ORDER BY created_at DESC LIMIT 1) r ON true
		 ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scenario{}
	for rows.Next() {
		var s Scenario
		var rid, rsum, rby *string
		var rat *time.Time
		if err := rows.Scan(&s.ID, &s.Name, &s.Description, &s.Request, &s.CreatedBy, &s.CreatedAt, &rid, &rsum, &rby, &rat); err != nil {
			return nil, err
		}
		if rid != nil {
			s.LastRun = &ScenarioRun{ID: *rid, Summary: *rsum, RunBy: *rby, CreatedAt: *rat}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RunScenario evaluates a scenario now, stores the run and states what changed since the last one.
func RunScenario(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*ScenarioRun, error) {
	var req WhatIfRequest
	if err := tx.QueryRow(ctx, `SELECT request FROM resilience_scenarios WHERE id=$1`, id).Scan(&req); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	res, err := WhatIf(ctx, tx, req)
	if err != nil {
		return nil, err
	}
	run := &ScenarioRun{ID: ids.New(), Summary: res.Summary, Result: res, Cascade: Cascade(res), RunBy: actor, CreatedAt: time.Now().UTC()}
	var prevRaw []byte
	err = tx.QueryRow(ctx, `SELECT result FROM resilience_runs WHERE scenario_id=$1 ORDER BY created_at DESC LIMIT 1`, id).Scan(&prevRaw)
	if err == nil {
		var prev WhatIfResult
		if json.Unmarshal(prevRaw, &prev) == nil {
			run.Changes = diffResults(&prev, res)
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO resilience_runs(id,tenant_id,cell_id,scenario_id,result,summary,run_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		run.ID, tenantID, cellID, id, res, res.Summary, actor); err != nil {
		return nil, err
	}
	return run, nil
}

// diffResults names entities whose effect changed between two runs.
func diffResults(prev, cur *WhatIfResult) []string {
	before := map[string]string{}
	for _, a := range prev.Affected {
		before[a.Name] = a.Effect
	}
	after := map[string]string{}
	for _, a := range cur.Affected {
		after[a.Name] = a.Effect
	}
	var out []string
	for n, e := range after {
		switch b, ok := before[n]; {
		case !ok:
			out = append(out, fmt.Sprintf("%s is now affected (%s)", n, e))
		case b != e:
			out = append(out, fmt.Sprintf("%s: %s -> %s", n, b, e))
		}
	}
	for n := range before {
		if _, ok := after[n]; !ok {
			out = append(out, n+" is no longer affected")
		}
	}
	sort.Strings(out)
	return out
}

// DeleteScenario removes a scenario and its runs.
func DeleteScenario(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM resilience_scenarios WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
