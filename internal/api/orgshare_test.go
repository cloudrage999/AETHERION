package api

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

func TestOrgShare(t *testing.T) {
	var o orgShare
	ctx := context.Background()
	var done []func()
	for range 3 {
		d, err := o.enter(ctx, "a", 3, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		done = append(done, d)
	}
	if _, err := o.enter(ctx, "a", 3, 10*time.Millisecond); !errors.Is(err, errOrgBusy) {
		t.Fatalf("a fourth connection for a: %v", err)
	}
	b, err := o.enter(ctx, "b", 3, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("b waits for a: %v", err)
	}
	b()
	done[0]()
	if d, err := o.enter(ctx, "a", 3, time.Second); err != nil {
		t.Fatal(err)
	} else {
		d()
	}
	done[1]()
	done[2]()
	if len(o.orgs) != 0 {
		t.Fatalf("idle organizations are kept: %d", len(o.orgs))
	}
	if share(20) != 15 || share(1) != 2 {
		t.Fatal(share(20), share(1))
	}
}

// One organization fills its share with slow statements; another is still served at once.
func TestOneOrganizationLeavesRoom(t *testing.T) {
	url := os.Getenv("AETHER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set")
	}
	d, err := db.Open(t.Context(), url, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := &Server{DB: d}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for range 12 {
		go s.limitedTx(ctx, "a", func(tx pgx.Tx) error { _, err := tx.Exec(ctx, "SELECT pg_sleep(3)"); return err })
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if err := s.limitedTx(ctx, "b", func(tx pgx.Tx) error { _, err := tx.Exec(ctx, "SELECT 1"); return err }); err != nil || time.Since(start) > time.Second {
		t.Fatalf("b waited %s: %v", time.Since(start), err)
	}
	err = s.limitedTx(ctx, "b", func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='50ms'"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "SELECT pg_sleep(1)")
		return err
	})
	var ae *httpx.Error
	if !errors.As(err, &ae) || ae.Status != 503 {
		t.Fatalf("a statement over its time: %v", err)
	}
}
