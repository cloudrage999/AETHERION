package ai

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// reservationLife is longer than a request can run: every endpoint of an alias may take a
// minute. A reservation only outlives its request when the server stopped.
const reservationLife = 15 * time.Minute

// running is what a principal's unfinished requests may still use.
type running struct {
	requests int
	tokens   int64
	cost     float64
}

// lockPrincipal makes the limit checks of one principal wait for each other until the
// transaction ends, and returns what is running.
func lockPrincipal(ctx context.Context, tx pgx.Tx, tenantID, principal string) (running, error) {
	var r running
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ai:' || $1 || ':' || $2, 0))`, tenantID, principal); err != nil {
		return r, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ai_reservations WHERE principal=$1 AND expires_at < now()`, principal); err != nil {
		return r, err
	}
	err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(sum(tokens),0)::bigint, COALESCE(sum(cost),0)::float8 FROM ai_reservations WHERE principal=$1`, principal).
		Scan(&r.requests, &r.tokens, &r.cost)
	return r, err
}

// reserve counts a request that is about to run with the most it is likely to use.
func reserve(ctx context.Context, tx pgx.Tx, id, tenantID, principal string, in ChatInput, plan []routeTarget) error {
	size := 0
	for _, m := range in.Messages {
		size += len(m.Content)
	}
	input, output := int64(size/4+1), int64(in.MaxTokens)
	if output == 0 {
		output = 1024
	}
	cost := 0.0
	for _, t := range plan {
		if t.skip == "" {
			cost = max(cost, float64(input)*t.model.PriceInPerMTok/1e6+float64(output)*t.model.PriceOutPerMTok/1e6)
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO ai_reservations (id, tenant_id, principal, tokens, cost, expires_at) VALUES ($1,$2,$3,$4,$5,now()+make_interval(secs => $6))`,
		id, tenantID, principal, input+output, cost, reservationLife.Seconds())
	return err
}
