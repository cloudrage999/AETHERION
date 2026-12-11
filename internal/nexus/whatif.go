package nexus

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// What-if simulation (CAP-NEX-014): read-only scenarios over the live resource graph. Nothing is
// changed; every result carries its level, evidence, assumptions and unknowns.

// Scenario kinds.
const (
	ScenarioFailure   = "entity_failure"     // hosts, databases or services go down
	ScenarioRemoval   = "connection_removal" // a platform or provider is removed or replaced
	ScenarioTraffic   = "traffic_multiplier" // load on an entry point grows by a factor
	ScenarioDBMigrate = "database_migration" // a database is migrated (moved or upgraded)
)

// WhatIfRequest describes one scenario.
type WhatIfRequest struct {
	Scenario     string   `json:"scenario"`
	EntityIDs    []string `json:"entity_ids,omitempty"`
	ConnectionID string   `json:"connection_id,omitempty"`
	Factor       float64  `json:"factor,omitempty"`
	MaxDepth     int      `json:"max_depth,omitempty"`
}

// AffectedEntity is one entity in a scenario result.
type AffectedEntity struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	Effect     string  `json:"effect"` // down | degraded | at_risk | needs_capacity | migrating
	Confidence float64 `json:"confidence"`
	Depth      int     `json:"depth"`
	Detail     string  `json:"detail,omitempty"`
	Simulated  bool    `json:"simulated"`
}

// WhatIfResult is a scenario outcome.
type WhatIfResult struct {
	Scenario    string           `json:"scenario"`
	Level       string           `json:"level"`
	Summary     string           `json:"summary"`
	Failed      []AffectedEntity `json:"failed"`
	Affected    []AffectedEntity `json:"affected"`
	Counts      map[string]int   `json:"counts"`
	CostDelta   *float64         `json:"monthly_cost_delta,omitempty"`
	Currency    string           `json:"currency,omitempty"`
	Evidence    []string         `json:"evidence"`
	Assumptions []string         `json:"assumptions"`
	Unknowns    []Unknown        `json:"unknowns"`
	ComputedAt  time.Time        `json:"computed_at"`
}

// ErrScenario is a request error.
var ErrScenario = errors.New("invalid scenario")

func entity(ctx context.Context, tx pgx.Tx, id string) (AffectedEntity, error) {
	var e AffectedEntity
	err := tx.QueryRow(ctx, `SELECT id,name,type,simulated FROM entities WHERE id=$1`, id).Scan(&e.ID, &e.Name, &e.Type, &e.Simulated)
	return e, err
}

// WhatIf runs a scenario.
func WhatIf(ctx context.Context, tx pgx.Tx, req WhatIfRequest) (*WhatIfResult, error) {
	if req.MaxDepth < 1 || req.MaxDepth > 10 {
		req.MaxDepth = 6
	}
	res := &WhatIfResult{Scenario: req.Scenario, Level: LevelGraphDerived, Failed: []AffectedEntity{}, Affected: []AffectedEntity{}, Counts: map[string]int{},
		Evidence: []string{}, Assumptions: []string{}, Unknowns: []Unknown{}, ComputedAt: time.Now().UTC()}
	switch req.Scenario {
	case ScenarioFailure, ScenarioDBMigrate:
		if len(req.EntityIDs) == 0 || len(req.EntityIDs) > 100 {
			return nil, fmt.Errorf("%w: entity_ids must list 1 to 100 entities", ErrScenario)
		}
		if err := failure(ctx, tx, req, res); err != nil {
			return nil, err
		}
	case ScenarioRemoval:
		if req.ConnectionID == "" {
			return nil, fmt.Errorf("%w: connection_id is required", ErrScenario)
		}
		rows, err := tx.Query(ctx, `SELECT id FROM entities WHERE connection_id=$1 AND lifecycle_state <> 'retired' LIMIT 5000`, req.ConnectionID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				req.EntityIDs = append(req.EntityIDs, id)
			}
		}
		rows.Close()
		if len(req.EntityIDs) == 0 {
			return nil, fmt.Errorf("%w: the connection has no discovered entities", ErrScenario)
		}
		if err := failure(ctx, tx, req, res); err != nil {
			return nil, err
		}
		res.Assumptions = append(res.Assumptions, "everything the connection discovered disappears at once; a replacement would have to provide the same dependencies")
	case ScenarioTraffic:
		if len(req.EntityIDs) != 1 || req.Factor <= 1 || req.Factor > 100 {
			return nil, fmt.Errorf("%w: traffic needs one entry entity and a factor between 1 and 100", ErrScenario)
		}
		if err := traffic(ctx, tx, req, res); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: scenario must be %s, %s, %s or %s", ErrScenario, ScenarioFailure, ScenarioRemoval, ScenarioTraffic, ScenarioDBMigrate)
	}
	for _, a := range res.Affected {
		res.Counts[a.Effect]++
	}
	res.Counts["failed"] = len(res.Failed)
	return res, nil
}

// failure marks the given entities failed and walks what depends on them.
func failure(ctx context.Context, tx pgx.Tx, req WhatIfRequest, res *WhatIfResult) error {
	failed := map[string]bool{}
	for _, id := range req.EntityIDs {
		e, err := entity(ctx, tx, id)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: entity %s not found", ErrScenario, id)
			}
			return err
		}
		e.Effect, e.Confidence = "down", 1
		if req.Scenario == ScenarioDBMigrate {
			e.Effect = "migrating"
		}
		failed[id] = true
		res.Failed = append(res.Failed, e)
	}
	best := map[string]ImpactedEntity{}
	for _, id := range req.EntityIDs {
		imp, err := BlastRadius(ctx, tx, id, req.MaxDepth)
		if err != nil {
			return err
		}
		for _, ie := range imp.Impacted {
			if failed[ie.ID] {
				continue
			}
			if cur, ok := best[ie.ID]; !ok || ie.Confidence > cur.Confidence {
				best[ie.ID] = ie
			}
		}
		res.Unknowns = mergeUnknowns(res.Unknowns, imp.Unknowns)
	}
	// Redundancy: a direct dependent that also depends on a surviving entity of the same type
	// as a failed one is degraded rather than down.
	for id, ie := range best {
		a := AffectedEntity{ID: id, Name: ie.Name, Type: ie.Type, Confidence: ie.Confidence, Depth: ie.Depth, Simulated: ie.Simulated, Effect: "down"}
		if ie.Via == "contains" {
			a.Effect, a.Detail = "down", "contained in a failed entity"
		} else {
			var alive int
			_ = tx.QueryRow(ctx, `
				SELECT count(*) FROM relationships r JOIN entities d ON d.id=r.dst_id
				 WHERE r.src_id=$1 AND r.type='depends_on' AND r.valid_to IS NULL AND NOT (r.dst_id = ANY($2))
				   AND d.type IN (SELECT type FROM entities WHERE id = ANY($2))`, id, req.EntityIDs).Scan(&alive)
			if alive > 0 {
				a.Effect, a.Detail = "degraded", fmt.Sprintf("still has %d other dependenc%s of the same type", alive, map[bool]string{true: "y", false: "ies"}[alive == 1])
			}
		}
		if req.Scenario == ScenarioDBMigrate {
			a.Effect = "at_risk"
			a.Detail = "uses the database during the migration: expect a cut-over window and check driver and schema compatibility"
		}
		if ie.Confidence < LowConfidenceThreshold {
			a.Detail += " (low-confidence path)"
		}
		res.Affected = append(res.Affected, a)
	}
	sort.Slice(res.Affected, func(i, j int) bool {
		if res.Affected[i].Depth != res.Affected[j].Depth {
			return res.Affected[i].Depth < res.Affected[j].Depth
		}
		return res.Affected[i].Name < res.Affected[j].Name
	})
	// Hosts: which workloads run there is only known through runs_on / hosted_on edges.
	for _, f := range res.Failed {
		if f.Type == "host" {
			var n int
			_ = tx.QueryRow(ctx, `SELECT count(*) FROM relationships WHERE dst_id=$1 AND type IN ('runs_on','hosted_on','depends_on') AND valid_to IS NULL`, f.ID).Scan(&n)
			if n == 0 {
				res.Unknowns = append(res.Unknowns, Unknown{Question: "Which workloads run on host " + f.Name + "?", ResolvedBy: "discover workload placement (pods on nodes, VMs on hosts) so runs_on edges exist"})
			}
		}
	}
	res.Evidence = append(res.Evidence, fmt.Sprintf("%d failed entit%s, %d affected through the live graph (max depth %d)", len(res.Failed), map[bool]string{true: "y", false: "ies"}[len(res.Failed) == 1], len(res.Affected), req.MaxDepth))
	res.Assumptions = append(res.Assumptions,
		"failure propagates along reverse depends_on and contains edges",
		"a dependent that still reaches another entity of the same type is degraded, not down; real failover behaviour is not tested")
	switch req.Scenario {
	case ScenarioDBMigrate:
		res.Assumptions = append(res.Assumptions, "every client of the database sees the cut-over")
		res.Unknowns = append(res.Unknowns, Unknown{Question: "Are the clients' drivers and queries compatible with the target database?", ResolvedBy: "rehearse the migration in an ephemeral environment with the clients' tests"})
		res.Summary = fmt.Sprintf("migrating %d database(s) puts %d dependent(s) at risk", len(res.Failed), len(res.Affected))
	default:
		down := 0
		for _, a := range res.Affected {
			if a.Effect == "down" {
				down++
			}
		}
		res.Summary = fmt.Sprintf("%d entit%s fail; %d dependent(s) go down and %d are degraded", len(res.Failed), map[bool]string{true: "y", false: "ies"}[len(res.Failed) == 1], down, len(res.Affected)-down)
	}
	return nil
}

// traffic walks what the entry point depends on and scales replica counts linearly.
func traffic(ctx context.Context, tx pgx.Tx, req WhatIfRequest, res *WhatIfResult) error {
	root, err := entity(ctx, tx, req.EntityIDs[0])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: entity not found", ErrScenario)
		}
		return err
	}
	res.Level = LevelEstimate
	rows, err := tx.Query(ctx, `
		WITH RECURSIVE walk(id, depth, path, conf) AS (
		  SELECT $1::uuid, 0, ARRAY[$1::uuid], 1.0::double precision
		  UNION ALL
		  SELECT r.dst_id, w.depth+1, w.path || r.dst_id, w.conf * r.confidence::double precision
		    FROM walk w JOIN relationships r ON r.src_id=w.id AND r.type='depends_on' AND r.valid_to IS NULL
		   WHERE w.depth < $2 AND NOT r.dst_id = ANY(w.path)
		)
		SELECT DISTINCT ON (w.id) w.id, e.name, e.type, e.simulated, w.depth, w.conf, coalesce(e.observed_state->>'replicas','')
		  FROM walk w JOIN entities e ON e.id=w.id
		 ORDER BY w.id, w.conf DESC`, root.ID, req.MaxDepth)
	if err != nil {
		return err
	}
	var ids []string
	var noReplicas []string
	var totalCost, deltaCost float64
	currency := ""
	for rows.Next() {
		var a AffectedEntity
		var reps string
		if err := rows.Scan(&a.ID, &a.Name, &a.Type, &a.Simulated, &a.Depth, &a.Confidence, &reps); err != nil {
			rows.Close()
			return err
		}
		if r, err := strconv.Atoi(reps); err == nil {
			need := int(math.Ceil(float64(r) * req.Factor))
			a.Effect, a.Detail = "needs_capacity", fmt.Sprintf("replicas %d -> %d", r, need)
		} else {
			a.Effect, a.Detail = "at_risk", "no replica count: capacity headroom unknown"
			noReplicas = append(noReplicas, a.Name)
		}
		ids = append(ids, a.ID)
		res.Affected = append(res.Affected, a)
	}
	rows.Close()
	sort.Slice(res.Affected, func(i, j int) bool {
		if res.Affected[i].Depth != res.Affected[j].Depth {
			return res.Affected[i].Depth < res.Affected[j].Depth
		}
		return res.Affected[i].Name < res.Affected[j].Name
	})
	var amount *float64
	var cur *string
	_ = tx.QueryRow(ctx, `SELECT sum(amount)::float8, min(currency) FROM cost_records WHERE entity_id = ANY($1) AND kind='actual' AND period_start >= now() - interval '30 days'`, ids).Scan(&amount, &cur)
	if amount != nil && cur != nil {
		totalCost, currency = *amount, *cur
		deltaCost = totalCost * (req.Factor - 1)
		res.CostDelta, res.Currency = round2(deltaCost), currency
		res.Evidence = append(res.Evidence, fmt.Sprintf("actual cost of the dependency chain over 30 days: %.2f %s", totalCost, currency))
	} else {
		res.Unknowns = append(res.Unknowns, Unknown{Question: "What does the extra capacity cost?", ResolvedBy: "import cost data attributed to the entities in the chain"})
	}
	if len(noReplicas) > 0 {
		sort.Strings(noReplicas)
		res.Unknowns = append(res.Unknowns, Unknown{Question: "How much headroom do " + joinMax(noReplicas, 5) + " have?", ResolvedBy: "record capacity (connections, throughput limits) or run a load test against them"})
	}
	res.Evidence = append(res.Evidence, fmt.Sprintf("dependency chain of %s: %d entities (max depth %d)", root.Name, len(res.Affected), req.MaxDepth))
	res.Assumptions = append(res.Assumptions, "load grows by the same factor on every entity the entry point depends on", "capacity scales linearly with replicas", "no caching or batching absorbs the extra load")
	res.Summary = fmt.Sprintf("%.1fx traffic on %s reaches %d entities; %d need more replicas and %d have unknown headroom", req.Factor, root.Name, len(res.Affected), len(res.Affected)-len(noReplicas), len(noReplicas))
	return nil
}

func joinMax(s []string, n int) string {
	if len(s) > n {
		return fmt.Sprintf("%s and %d more", joinComma(s[:n]), len(s)-n)
	}
	return joinComma(s)
}

func joinComma(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}

func mergeUnknowns(a, b []Unknown) []Unknown {
	seen := map[string]bool{}
	for _, u := range a {
		seen[u.Question] = true
	}
	for _, u := range b {
		if !seen[u.Question] {
			a = append(a, u)
			seen[u.Question] = true
		}
	}
	return a
}
