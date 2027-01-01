package api

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// orgShare keeps one organization from taking every database connection of this replica
// (CAP-REL-001). An organization may use three quarters of the pool; what it asks for beyond
// that waits in its own short queue, and past the queue it is told to slow down, while the
// other organizations go on.
type orgShare struct {
	mu   sync.Mutex
	orgs map[string]*orgSlots
}

type orgSlots struct {
	sem   chan struct{}
	users int // running and waiting
}

const (
	orgQueueFactor = 8               // waiting requests per connection of the share
	orgQueueWait   = 5 * time.Second // also ends a request that waits for itself
)

var errOrgBusy = httpx.Errorf(429, "organization_busy", "this organization has too many requests running; retry shortly")

// share is the number of connections one organization may hold out of pool.
func share(pool int32) int { return max(2, int(pool)*3/4) }

// enter waits for one of the organization's connections; call the returned func when done.
func (o *orgShare) enter(ctx context.Context, org string, limit int, wait time.Duration) (func(), error) {
	o.mu.Lock()
	if o.orgs == nil {
		o.orgs = map[string]*orgSlots{}
	}
	s := o.orgs[org]
	if s == nil {
		s = &orgSlots{sem: make(chan struct{}, limit)}
		o.orgs[org] = s
	}
	if s.users >= limit*(1+orgQueueFactor) {
		o.mu.Unlock()
		return nil, errOrgBusy
	}
	s.users++
	o.mu.Unlock()
	leave := func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if s.users--; s.users == 0 {
			delete(o.orgs, org)
		}
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	case <-t.C:
		leave()
		return nil, errOrgBusy
	}
}

// requestStatementTimeout ends a single statement of a request. Background work and
// migrations do not pass here and have no such limit.
const requestStatementTimeout = "30s"

// limitedTx runs fn in the organization's transaction within its share of the pool.
func (s *Server) limitedTx(ctx context.Context, orgID string, fn func(tx pgx.Tx) error) error {
	done, err := s.share.enter(ctx, orgID, share(s.DB.Pool.Config().MaxConns), orgQueueWait)
	if err != nil {
		return err
	}
	defer done()
	err = s.DB.InTenant(ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '`+requestStatementTimeout+`'`); err != nil {
			return err
		}
		return fn(tx)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" && ctx.Err() == nil {
		return httpx.Errorf(503, "query_timeout", "the database did not answer within %s; narrow the request", requestStatementTimeout)
	}
	return err
}
