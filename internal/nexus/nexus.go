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

// BlastRadius walks the live graph from target: entities that depend on it (reverse
// depends_on edges) and entities it contains (contains edges), up to maxDepth hops.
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
	rows, err := tx.Query(ctx, `
		WITH RECURSIVE walk(id, depth, path, conf, via, methods) AS (
		  SELECT $1::uuid, 0, ARRAY[$1::uuid], 1.0::double precision, ''::text, ARRAY[]::text[]
		  UNION ALL
		  SELECT n.next, w.depth + 1, w.path || n.next, w.conf * n.confidence, n.type, w.methods || n.discovery_method
		  FROM walk w
		  JOIN LATERAL (
		    SELECT CASE WHEN r.type='contains' THEN r.dst_id ELSE r.src_id END AS next, r.type, r.confidence::double precision AS confidence, r.discovery_method
		    FROM relationships r
		    WHERE r.valid_to IS NULL AND ((r.type='contains' AND r.src_id=w.id) OR (r.type='depends_on' AND r.dst_id=w.id))
		  ) n ON true
		  WHERE w.depth < $2 AND NOT n.next = ANY(w.path)
		)
		SELECT DISTINCT ON (w.id) w.id, e.name, e.type, e.simulated, e.last_seen, w.depth, w.conf, w.via, w.methods
		FROM walk w JOIN entities e ON e.id=w.id
		WHERE w.depth > 0
		ORDER BY w.id, w.conf DESC, w.depth ASC
		LIMIT 5000`, targetID, maxDepth)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	oldest, newest := lastSeen, lastSeen
	methods := map[string]int{}
	for rows.Next() {
		var ie ImpactedEntity
		var seen time.Time
		if err := rows.Scan(&ie.ID, &ie.Name, &ie.Type, &ie.Simulated, &seen, &ie.Depth, &ie.Confidence, &ie.Via, &ie.Methods); err != nil {
			return nil, err
		}
		if seen.Before(oldest) {
			oldest = seen
		}
		if seen.After(newest) {
			newest = seen
		}
		for _, m := range ie.Methods {
			methods[m]++
		}
		if ie.Confidence < LowConfidenceThreshold {
			res.LowConfidence++
		}
		res.Summary[ie.Type]++
		res.Impacted = append(res.Impacted, ie)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(res.Impacted, func(i, j int) bool {
		if res.Impacted[i].Depth != res.Impacted[j].Depth {
			return res.Impacted[i].Depth < res.Impacted[j].Depth
		}
		return res.Impacted[i].Name < res.Impacted[j].Name
	})
	res.Freshness = Freshness{OldestObservation: &oldest, NewestObservation: &newest, MaxAgeSeconds: int64(time.Since(oldest).Seconds())}
	res.Evidence = append(res.Evidence, fmt.Sprintf("resource graph traversal over %d live relationships paths (max depth %d)", len(res.Impacted), maxDepth))
	for m, n := range methods {
		res.Evidence = append(res.Evidence, fmt.Sprintf("%d hops learned by %s", n, m))
	}
	sort.Strings(res.Evidence[1:])
	res.Assumptions = []string{
		"Impact follows reverse depends_on edges and contains edges; other relationship types are not treated as impact paths.",
		"Path confidence is the product of edge confidences; inferred edges lower confidence and are flagged.",
		"The graph is only as complete as the connected systems and their last discovery.",
	}
	var incoming int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM relationships WHERE dst_id=$1 AND type='depends_on' AND valid_to IS NULL`, targetID).Scan(&incoming)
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
