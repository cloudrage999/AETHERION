package leader

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestFailover runs two electors on separate pools (two aetherd replicas) against real
// PostgreSQL: exactly one leads; when its connection is killed by the server the other takes
// over, and the first rejoins as a follower.
func TestFailover(t *testing.T) {
	url := os.Getenv("AETHER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	key := Key + time.Now().UnixNano()%100000
	pools := make([]*pgxpool.Pool, 2)
	els := make([]*Elector, 2)
	var running [2]atomic.Int32
	var wg sync.WaitGroup
	// Stop the electors before closing their pools (a pool waits for its connections).
	defer func() {
		cancel()
		wg.Wait()
		for _, p := range pools {
			if p != nil {
				p.Close()
			}
		}
	}()
	for i := range els {
		p, err := pgxpool.New(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		pools[i] = p
		els[i] = &Elector{Pool: p, Key: key, Interval: 200 * time.Millisecond}
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			els[i].Run(ctx, func(lctx context.Context) {
				running[i].Add(1)
				<-lctx.Done()
				running[i].Add(-1)
			})
		}()
	}
	waitOne := func() int {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			a, b := els[0].Leading(), els[1].Leading()
			if a != b {
				if running[0].Load()+running[1].Load() != 1 {
					continue
				}
				if a {
					return 0
				}
				return 1
			}
			if a && b {
				t.Fatal("two leaders")
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("no single leader")
		return -1
	}
	first := waitOne()
	// Hold for a while: leadership is stable and never doubled.
	for i := 0; i < 10; i++ {
		if els[0].Leading() && els[1].Leading() {
			t.Fatal("two leaders")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The server kills the leader's session, as a crashed node or a network cut would.
	if _, err := pools[1-first].Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND objid=$1 AND granted`, int32(key)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !els[1-first].Leading() {
		if time.Now().After(deadline) {
			t.Fatal("the follower did not take over")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := waitOne(); got != 1-first {
		t.Fatalf("leader %d, want %d", got, 1-first)
	}
}

// TestSilentLeaderLosesItsRole: a leader whose process hangs keeps its connection open, and the
// operating system still answers for it. Another replica takes over all the same.
func TestSilentLeaderLosesItsRole(t *testing.T) {
	url := os.Getenv("AETHER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	key, iv := Key+200000+time.Now().UnixNano()%100000, 200*time.Millisecond
	hung, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hung.Release()
	if !take(ctx, hung, key, iv, slog.Default()) {
		t.Fatal("the lock is free, but was not won")
	}
	// From here on the first leader says nothing.
	el := &Elector{Pool: pool, Key: key, Interval: iv}
	wg.Add(1)
	go func() { defer wg.Done(); el.Run(ctx, func(c context.Context) { <-c.Done() }) }()
	time.Sleep(iv)
	if el.Leading() {
		t.Fatal("two leaders")
	}
	for end := time.Now().Add(10 * time.Second); !el.Leading(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the silent leader kept its role")
		}
	}
	// A leader that works speaks in time and stays.
	time.Sleep(2 * silence * iv)
	if !el.Leading() {
		t.Fatal("a working leader lost its role")
	}
}
