package nexus

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// StaleAfter is the observation age beyond which a connection's slice of the graph is stale.
const StaleAfter = 24 * time.Hour

// ConnectionHealth is the freshness of one connection's observations.
type ConnectionHealth struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Provider        string     `json:"provider"`
	Status          string     `json:"status"`
	LastDiscoveryAt *time.Time `json:"last_discovery_at,omitempty"`
	AgeSeconds      int64      `json:"age_seconds"`
	Stale           bool       `json:"stale"`
	Entities        int        `json:"entities"`
	LastError       string     `json:"last_error,omitempty"`
}

// Coverage is how much of the graph carries governance metadata.
type Coverage struct {
	Entities      int     `json:"entities"`
	Live          int     `json:"live"`
	WithOwner     int     `json:"with_owner"`
	WithProject   int     `json:"with_project"`
	Governed      int     `json:"governed"`
	WithDesired   int     `json:"with_desired"`
	Relationships int     `json:"relationships"`
	AvgConfidence float64 `json:"avg_confidence"`
	LowConfidence int     `json:"low_confidence"`
	Orphans       int     `json:"orphans"` // live entities with no live relationship
	OwnerPct      float64 `json:"owner_pct"`
	ProjectPct    float64 `json:"project_pct"`
	ClassifiedPct float64 `json:"classified_pct"`
}

// Health is the graph health report (NEX-017): freshness per connection plus coverage.
type Health struct {
	Level       string             `json:"level"`
	Score       int                `json:"score"` // 0-100
	Connections []ConnectionHealth `json:"connections"`
	Coverage    Coverage           `json:"coverage"`
	Freshness   Freshness          `json:"freshness"`
	Evidence    []string           `json:"evidence"`
	Assumptions []string           `json:"assumptions"`
	Unknowns    []Unknown          `json:"unknowns"`
}

func pct(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(int(float64(n)*1000/float64(d))) / 10
}

// GraphHealth computes freshness and coverage for the tenant in tx.
func GraphHealth(ctx context.Context, tx pgx.Tx, now time.Time) (*Health, error) {
	h := &Health{Level: LevelDeterministic, Connections: []ConnectionHealth{}, Unknowns: []Unknown{}}
	rows, err := tx.Query(ctx, `
		SELECT c.id, c.name, c.provider, c.status, c.last_discovery_at, coalesce(c.last_error,''),
		       (SELECT count(*) FROM entities e WHERE e.connection_id=c.id AND e.lifecycle_state<>'missing')
		FROM connections c ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c ConnectionHealth
		if err := rows.Scan(&c.ID, &c.Name, &c.Provider, &c.Status, &c.LastDiscoveryAt, &c.LastError, &c.Entities); err != nil {
			rows.Close()
			return nil, err
		}
		if c.LastDiscoveryAt == nil {
			c.Stale = true
			c.AgeSeconds = -1
			h.Unknowns = append(h.Unknowns, Unknown{
				Question:   fmt.Sprintf("connection %q has never been discovered", c.Name),
				ResolvedBy: "run discovery on the connection",
			})
		} else {
			c.AgeSeconds = int64(now.Sub(*c.LastDiscoveryAt).Seconds())
			c.Stale = now.Sub(*c.LastDiscoveryAt) > StaleAfter
			if h.Freshness.OldestObservation == nil || c.LastDiscoveryAt.Before(*h.Freshness.OldestObservation) {
				t := *c.LastDiscoveryAt
				h.Freshness.OldestObservation = &t
			}
			if h.Freshness.NewestObservation == nil || c.LastDiscoveryAt.After(*h.Freshness.NewestObservation) {
				t := *c.LastDiscoveryAt
				h.Freshness.NewestObservation = &t
			}
			if c.AgeSeconds > h.Freshness.MaxAgeSeconds {
				h.Freshness.MaxAgeSeconds = c.AgeSeconds
			}
		}
		h.Connections = append(h.Connections, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	cv := &h.Coverage
	if err := tx.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE lifecycle_state<>'missing'),
		       count(*) FILTER (WHERE lifecycle_state<>'missing' AND owner_ref<>''),
		       count(*) FILTER (WHERE lifecycle_state<>'missing' AND project_id IS NOT NULL),
		       count(*) FILTER (WHERE lifecycle_state<>'missing' AND classification_source='governed'),
		       count(*) FILTER (WHERE lifecycle_state<>'missing' AND desired_state IS NOT NULL),
		       count(*) FILTER (WHERE lifecycle_state<>'missing' AND NOT EXISTS (
		           SELECT 1 FROM relationships r WHERE r.valid_to IS NULL AND (r.src_id=entities.id OR r.dst_id=entities.id)))
		FROM entities`).Scan(&cv.Entities, &cv.Live, &cv.WithOwner, &cv.WithProject, &cv.Governed, &cv.WithDesired, &cv.Orphans); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `
		SELECT count(*), coalesce(avg(confidence),0)::float8, count(*) FILTER (WHERE confidence < 0.5)
		FROM relationships WHERE valid_to IS NULL`).Scan(&cv.Relationships, &cv.AvgConfidence, &cv.LowConfidence); err != nil {
		return nil, err
	}
	cv.AvgConfidence = float64(int(cv.AvgConfidence*1000)) / 1000
	cv.OwnerPct = pct(cv.WithOwner, cv.Live)
	cv.ProjectPct = pct(cv.WithProject, cv.Live)
	cv.ClassifiedPct = pct(cv.Governed, cv.Live)

	// Score: half freshness, half coverage.
	fresh := 0
	for _, c := range h.Connections {
		if !c.Stale {
			fresh++
		}
	}
	freshPart := 50.0
	if len(h.Connections) > 0 {
		freshPart = 50 * float64(fresh) / float64(len(h.Connections))
	}
	covPart := 0.0
	if cv.Live > 0 {
		covPart = 50 * (cv.OwnerPct + cv.ProjectPct + cv.ClassifiedPct) / 300
	}
	h.Score = int(freshPart + covPart + 0.5)

	h.Evidence = []string{
		fmt.Sprintf("%d connections, %d stale", len(h.Connections), len(h.Connections)-fresh),
		fmt.Sprintf("%d live entities, %d live relationships", cv.Live, cv.Relationships),
	}
	h.Assumptions = []string{
		fmt.Sprintf("a connection is stale when its last discovery is older than %s", StaleAfter),
		"classification counts only when it was set by governance, not inferred by discovery",
	}
	if cv.Live > 0 && cv.WithOwner < cv.Live {
		h.Unknowns = append(h.Unknowns, Unknown{
			Question:   fmt.Sprintf("%d live entities have no owner", cv.Live-cv.WithOwner),
			ResolvedBy: "set owner_ref through entity governance",
		})
	}
	return h, nil
}
