// Package leader elects one aetherd replica to run the schedulers that must not run twice
// (backups, DR drills, compliance scans, housekeeping), for the resilient multi-node profile
// (CAP-DPL-003). Leadership is a PostgreSQL session advisory lock held on a dedicated
// connection: if the leader's process or connection dies, PostgreSQL releases the lock and
// another replica takes over at its next attempt. A process that hangs keeps its connection, so the
// session also ends when the leader has not spoken on it for a few intervals. Work that is already safe on every replica
// (rows claimed with FOR UPDATE SKIP LOCKED) does not need it.
package leader

import (
	"context"
	"log/slog"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Key is the advisory lock id for the scheduler leader.
const Key int64 = 7419002

// Elector runs fn while this process holds the lock.
type Elector struct {
	Pool     *pgxpool.Pool
	Key      int64
	Interval time.Duration // how often followers retry and the leader checks its connection
	Log      *slog.Logger
	leading  atomic.Bool
}

// Leading reports whether this process is the leader now.
func (e *Elector) Leading() bool { return e.leading.Load() }

// Run blocks until ctx ends. Each time leadership is won, fn runs with a context that is
// cancelled when leadership is lost.
func (e *Elector) Run(ctx context.Context, fn func(ctx context.Context)) {
	iv := e.Interval
	if iv <= 0 {
		iv = 5 * time.Second
	}
	log := e.Log
	if log == nil {
		log = slog.Default()
	}
	for ctx.Err() == nil {
		e.term(ctx, iv, log, fn)
		select {
		case <-ctx.Done():
		case <-time.After(iv):
		}
	}
}

// term tries to win the lock once and, if it does, leads until the connection fails or ctx ends.
func (e *Elector) term(ctx context.Context, iv time.Duration, log *slog.Logger, fn func(ctx context.Context)) {
	conn, err := e.Pool.Acquire(ctx)
	if err != nil {
		return
	}
	if !take(ctx, conn, e.Key, iv, log) {
		conn.Release()
		return
	}
	lctx, cancel := context.WithCancel(ctx)
	e.leading.Store(true)
	log.Info("scheduler leadership acquired")
	done := make(chan struct{})
	go func() { defer close(done); fn(lctx) }()
	t := time.NewTicker(iv)
	defer t.Stop()
	lost := false
	for !lost {
		select {
		case <-ctx.Done():
			lost = true
		case <-t.C:
			cctx, ccancel := context.WithTimeout(ctx, iv)
			if _, err := conn.Exec(cctx, `SELECT 1`); err != nil {
				log.Warn("scheduler leadership lost: connection failed", "err", err)
				lost = true
			}
			ccancel()
		}
	}
	cancel()
	<-done
	e.leading.Store(false)
	// Unlock on a healthy connection; a broken one is discarded and PostgreSQL drops the lock.
	uctx, ucancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := conn.Exec(uctx, `SELECT pg_advisory_unlock($1), set_config('idle_session_timeout','0',false)`, e.Key); err != nil {
		conn.Conn().Close(uctx) //nolint:errcheck
	}
	ucancel()
	conn.Release()
}

// silence is how many intervals a leader may say nothing before PostgreSQL ends its session.
const silence = 4

// take tries to win the lock on conn. The leader speaks on this connection once per interval, so
// PostgreSQL may end the session, and with it the lock, when the leader falls silent: its process
// hangs or its machine is suspended, while the connection itself stays up.
func take(ctx context.Context, conn *pgxpool.Conn, key int64, iv time.Duration, log *slog.Logger) bool {
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil || !got {
		return false
	}
	if _, err := conn.Exec(ctx, `SELECT set_config('idle_session_timeout',$1,false)`, strconv.FormatInt((silence*iv).Milliseconds(), 10)); err != nil {
		log.Warn("the database server does not end silent sessions; a hanging leader keeps its role until it is stopped", "err", err)
	}
	return true
}
