// Package nexus implements AETHERION NEXUS analyses over the resource graph. Every output
// follows the anti-hallucination contract (ADR-0012): level, evidence, assumptions,
// freshness and explicit unknowns.
package nexus

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// Output levels.
const (
	LevelDeterministic = "deterministic"
	LevelGraphDerived  = "graph_derived"
	LevelEstimate      = "estimate"
	LevelPrediction    = "prediction"
	LevelUnknown       = "unknown"
)

// Freshness describes the age of the observations used.
type Freshness struct {
	OldestObservation *time.Time `json:"oldest_observation,omitempty"`
	NewestObservation *time.Time `json:"newest_observation,omitempty"`
	MaxAgeSeconds     int64      `json:"max_age_seconds"`
}

// Unknown names a gap and what would resolve it.
type Unknown struct {
	Question   string `json:"question"`
	ResolvedBy string `json:"resolved_by"`
}

// ImpactedEntity is one entity in the blast radius.
type ImpactedEntity struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Depth      int      `json:"depth"`
	Confidence float64  `json:"confidence"` // product of edge confidences along the strongest path
	Via        string   `json:"via"`        // relationship type of the last hop
	Methods    []string `json:"methods"`    // discovery methods along the strongest path
	Simulated  bool     `json:"simulated"`
}

// Impact is a blast-radius analysis result.
type Impact struct {
	Level         string           `json:"level"`
	Target        ImpactedEntity   `json:"target"`
	MaxDepth      int              `json:"max_depth"`
	Impacted      []ImpactedEntity `json:"impacted"`
	Summary       map[string]int   `json:"summary"` // count by type
	LowConfidence int              `json:"low_confidence"`
	Evidence      []string         `json:"evidence"`
	Assumptions   []string         `json:"assumptions"`
	Freshness     Freshness        `json:"freshness"`
	Unknowns      []Unknown        `json:"unknowns"`
	ComputedAt    time.Time        `json:"computed_at"`
}

// LowConfidenceThreshold marks paths that should be displayed as uncertain.
const LowConfidenceThreshold = 0.6

// BlastRadius walks the live graph from target to what a change of it can reach: what it contains,
// hosts or manages, and what depends on, uses, calls or is routed through it, up to maxDepth hops
// (impactToDst and impactToSrc).
func BlastRadius(ctx context.Context, tx pgx.Tx, targetID string, maxDepth int) (*Impact, error) {
	if maxDepth < 1 || maxDepth > 10 {
		maxDepth = 6
	}
	res := &Impact{Level: LevelGraphDerived, MaxDepth: maxDepth, Summary: map[string]int{}, Impacted: []ImpactedEntity{}, ComputedAt: time.Now().UTC()}
	var lastSeen time.Time
	if err := tx.QueryRow(ctx, `SELECT id,name,type,simulated,last_seen FROM entities WHERE id=$1`, targetID).
		Scan(&res.Target.ID, &res.Target.Name, &res.Target.Type, &res.Target.Simulated, &lastSeen); err != nil {
		return nil, err
	}
	res.Target.Confidence = 1
	found, truncated, err := walk(ctx, tx, targetID, maxDepth, impactToDst, impactToSrc)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(found))
	for i, f := range found {
		ids[i] = f.id
	}
	infos, err := entityInfos(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	oldest, newest := lastSeen, lastSeen
	methods := map[string]int{}
	for _, f := range found {
		e, ok := infos[f.id]
		if !ok {
			continue
		}
		if e.lastSeen.Before(oldest) {
			oldest = e.lastSeen
		}
		if e.lastSeen.After(newest) {
			newest = e.lastSeen
		}
		for _, m := range f.methods {
			methods[m]++
		}
		if f.conf < LowConfidenceThreshold {
			res.LowConfidence++
		}
		res.Summary[e.typ]++
		res.Impacted = append(res.Impacted, ImpactedEntity{ID: f.id, Name: e.name, Type: e.typ, Simulated: e.simulated, Depth: f.depth, Confidence: f.conf, Via: f.via, Methods: f.methods})
	}
	sort.Slice(res.Impacted, func(i, j int) bool {
		if res.Impacted[i].Depth != res.Impacted[j].Depth {
			return res.Impacted[i].Depth < res.Impacted[j].Depth
		}
		return res.Impacted[i].Name < res.Impacted[j].Name
	})
	res.Freshness = Freshness{OldestObservation: &oldest, NewestObservation: &newest, MaxAgeSeconds: int64(time.Since(oldest).Seconds())}
	res.Evidence = append(res.Evidence, fmt.Sprintf("resource graph traversal reached %d entities (max depth %d)", len(res.Impacted), maxDepth))
	for m, n := range methods {
		res.Evidence = append(res.Evidence, fmt.Sprintf("%d hops learned by %s", n, m))
	}
	sort.Strings(res.Evidence[1:])
	res.Assumptions = []string{
		"Impact reaches what the target contains, hosts or manages, and what depends on, uses, calls or is routed through it. Monitoring, alerting and provenance relationships do not carry impact.",
		"Path confidence is the product of edge confidences; inferred edges lower confidence and are flagged.",
		"The graph is only as complete as the connected systems and their last discovery.",
	}
	if truncated {
		res.Unknowns = append(res.Unknowns, Unknown{
			Question:   fmt.Sprintf("What else is affected? The analysis stopped at %d entities.", maxReached),
			ResolvedBy: "Analyse a smaller target or a lower depth.",
		})
	}
	var incoming int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM relationships WHERE dst_id=$1 AND type = ANY($2) AND valid_to IS NULL`, targetID, impactToSrc).Scan(&incoming); err != nil {
		return nil, err
	}
	var runtime int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM relationships WHERE discovery_method='observed_runtime' AND valid_to IS NULL`).Scan(&runtime)
	if incoming == 0 {
		res.Unknowns = append(res.Unknowns, Unknown{
			Question:   "Which applications outside the discovered systems use this resource?",
			ResolvedBy: "Connect application platforms (Kubernetes, CI/CD) or telemetry (traces, connection stats) so consumers appear as depends_on edges.",
		})
	}
	if runtime == 0 {
		res.Unknowns = append(res.Unknowns, Unknown{
			Question:   "Do runtime call paths differ from configured ones?",
			ResolvedBy: "Add a telemetry connector (OpenTelemetry/Prometheus) to observe runtime dependencies.",
		})
	}
	if res.Freshness.MaxAgeSeconds > 24*3600 {
		res.Unknowns = append(res.Unknowns, Unknown{Question: "Has the environment changed since the last discovery (over 24h ago)?", ResolvedBy: "Re-run discovery."})
	}
	return res, nil
}
