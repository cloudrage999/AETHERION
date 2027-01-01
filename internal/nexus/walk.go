package nexus

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// How a change travels along a relationship "src type dst". Types in neither list do not carry
// impact: monitoring, silences, alerts on something, what produced it.
var (
	// A change of src reaches dst.
	impactToDst = []string{"contains", "hosts", "manages", "instance", "scales", "deploys_to", "applies_to", "replicates_to"}
	// A change of dst reaches src.
	impactToSrc = []string{"depends_on", "uses", "calls", "connects_to", "connected_to", "attached_to", "mounts", "routes_to",
		"bound_to", "runs", "runs_on", "consumes", "stored_in", "notifies", "owned_by", "member_of", "replica_of", "deploys_to"}
	// Load on src becomes load on dst.
	loadToDst = []string{"depends_on", "calls", "routes_to"}
)

// maxReached bounds one walk. Beyond it the result says that it is incomplete.
const maxReached = 5000

// reached is one entity found by walk, along the path with the highest confidence.
type reached struct {
	id      string
	depth   int
	conf    float64
	via     string
	methods []string
}

// walk follows live relationships from the starts, layer by layer. It keeps the best path per entity
// instead of every path, because the number of paths grows exponentially in a dense graph.
func walk(ctx context.Context, tx pgx.Tx, starts []string, maxDepth int, toDst, toSrc []string) (out []reached, truncated bool, err error) {
	type edge struct {
		next, typ, method string
		conf              float64
	}
	best := map[string]reached{}
	for _, id := range starts {
		best[id] = reached{id: id, conf: 1}
	}
	limit := maxReached + len(best)
	edges := map[string][]edge{} // loaded once per entity
	frontier := append([]string{}, starts...)
	for depth := 1; depth <= maxDepth && len(frontier) > 0; depth++ {
		var load []string
		for _, id := range frontier {
			if _, ok := edges[id]; !ok {
				edges[id] = nil
				load = append(load, id)
			}
		}
		rows, err := tx.Query(ctx, `SELECT src_id::text, dst_id::text, type, confidence::double precision, discovery_method
			FROM relationships WHERE valid_to IS NULL AND src_id = ANY($1::uuid[]) AND type = ANY($2)
			UNION ALL
			SELECT dst_id::text, src_id::text, type, confidence::double precision, discovery_method
			FROM relationships WHERE valid_to IS NULL AND dst_id = ANY($1::uuid[]) AND type = ANY($3)`, load, toDst, append([]string{}, toSrc...))
		if err != nil {
			return nil, false, err
		}
		for rows.Next() {
			var from string
			var e edge
			if err := rows.Scan(&from, &e.next, &e.typ, &e.conf, &e.method); err != nil {
				rows.Close()
				return nil, false, err
			}
			edges[from] = append(edges[from], e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		// Paths of this layer extend only paths of the layer before, so depth stays exact.
		next := map[string]reached{}
		for _, id := range frontier {
			from := best[id]
			for _, e := range edges[id] {
				conf := from.conf * e.conf
				if b, ok := best[e.next]; ok && b.conf >= conf {
					continue
				}
				if n, ok := next[e.next]; ok && n.conf >= conf {
					continue
				}
				if _, known := best[e.next]; !known && len(best)+len(next) >= limit {
					truncated = true
					continue
				}
				next[e.next] = reached{id: e.next, depth: depth, conf: conf, via: e.typ, methods: append(append([]string{}, from.methods...), e.method)}
			}
		}
		frontier = frontier[:0]
		for id, n := range next {
			best[id] = n
			frontier = append(frontier, id)
		}
	}
	for _, id := range starts {
		delete(best, id)
	}
	for _, n := range best {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out, truncated, nil
}

type entityInfo struct {
	name, typ, replicas string
	simulated           bool
	lastSeen            time.Time
}

func entityInfos(ctx context.Context, tx pgx.Tx, ids []string) (map[string]entityInfo, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,name,type,simulated,last_seen,coalesce(observed_state->>'replicas','') FROM entities WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]entityInfo{}
	for rows.Next() {
		var id string
		var e entityInfo
		if err := rows.Scan(&id, &e.name, &e.typ, &e.simulated, &e.lastSeen, &e.replicas); err != nil {
			return nil, err
		}
		out[id] = e
	}
	return out, rows.Err()
}
