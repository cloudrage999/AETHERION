package memory

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---- global search (CAP-CMD-004) ----

// Hit is one search result.
type Hit struct {
	Kind     string     `json:"kind"`
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Subtitle string     `json:"subtitle"`
	Status   string     `json:"status,omitempty"`
	At       *time.Time `json:"at,omitempty"`
	Score    int        `json:"score"`
}

// SearchKinds lists what search covers, in display order.
var SearchKinds = []string{"service", "entity", "environment", "change", "incident", "decision", "lesson", "runbook", "project"}

// Each query returns id, title, subtitle, status, time and the text to rank on.
var searchQueries = map[string]string{
	"service":     `SELECT id::text, title, name || CASE WHEN team <> '' THEN ' · ' || team ELSE '' END || ' · tier ' || tier, '', created_at, name || ' ' || title || ' ' || team FROM ops_services`,
	"entity":      `SELECT id::text, name, type || ' · ' || provider || ' · ' || provider_ref, lifecycle_state, last_seen, name || ' ' || provider_ref || ' ' || type FROM entities`,
	"environment": `SELECT id::text, name, type, status, created_at, name || ' ' || type FROM environments WHERE status <> 'torn_down'`,
	"change":      `SELECT id::text, title, operation || ' · ' || environment, status, created_at, title || ' ' || operation FROM change_requests`,
	"incident":    `SELECT id::text, 'INC-' || number || ': ' || title, severity || ' · ' || impact, status, started_at, title || ' ' || summary || ' INC-' || number FROM incidents`,
	"decision":    `SELECT id::text, 'ADR-' || number || ': ' || title, array_to_string(tags, ', '), status, created_at, title || ' ' || context || ' ' || decision || ' ' || array_to_string(tags, ' ') || ' ADR-' || number FROM mem_decisions`,
	"lesson":      `SELECT id::text, title, left(body, 140), status, created_at, title || ' ' || body || ' ' || array_to_string(tags, ' ') FROM mem_lessons WHERE status='active'`,
	"runbook":     `SELECT DISTINCT ON (name) id::text, title, name || ' v' || version, '', created_at, name || ' ' || title || ' ' || description FROM runbooks ORDER BY name, version DESC`,
	"project":     `SELECT id::text, name, slug, '', created_at, name || ' ' || slug || ' ' || description FROM projects`,
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Search finds things whose name or text contains every word of q, across the kinds the caller
// may read. Exact title matches rank first, then title prefixes, then title words, then text.
func (s *Service) Search(ctx context.Context, tx pgx.Tx, q string, allowed []string, limit int) ([]Hit, error) {
	q = strings.TrimSpace(q)
	if len([]rune(q)) < 2 {
		return nil, bad("search needs at least 2 characters")
	}
	if len(q) > 200 {
		return nil, bad("search is limited to 200 characters")
	}
	words := strings.Fields(strings.ToLower(q))
	if len(words) > 8 {
		words = words[:8]
	}
	out := []Hit{}
	for _, kind := range SearchKinds {
		if !slices.Contains(allowed, kind) {
			continue
		}
		// Every word must appear in the text; rank on the title.
		where := ""
		args := []any{strings.ToLower(q), escapeLike(strings.ToLower(q)) + "%", "% " + escapeLike(strings.ToLower(q)) + "%"}
		for _, w := range words {
			args = append(args, "%"+escapeLike(w)+"%")
			if where != "" {
				where += " AND "
			}
			where += "lower(txt) LIKE $" + strconv.Itoa(len(args))
		}
		sql := `SELECT id, title, subtitle, status, at, CASE WHEN lower(title)=$1 THEN 100 WHEN lower(title) LIKE $2 THEN 60 WHEN lower(title) LIKE $3 THEN 40 ELSE 10 END AS score
			FROM (` + searchQueries[kind] + `) AS x(id, title, subtitle, status, at, txt) WHERE ` + where + ` ORDER BY score DESC, at DESC NULLS LAST LIMIT ` + strconv.Itoa(limit)
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		hits, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Hit, error) {
			h := Hit{Kind: kind}
			return h, r.Scan(&h.ID, &h.Title, &h.Subtitle, &h.Status, &h.At, &h.Score)
		})
		if err != nil {
			return nil, err
		}
		out = append(out, hits...)
	}
	slices.SortStableFunc(out, func(a, b Hit) int { return b.Score - a.Score })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
