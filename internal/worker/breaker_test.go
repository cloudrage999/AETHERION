package worker

import (
	"errors"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestBreaker(t *testing.T) {
	now := time.Unix(0, 0)
	b := NewBreaker(3, 30*time.Second)
	b.now = func() time.Time { return now }
	down := &provider.Error{Class: provider.ClassTransient, Code: provider.CodeUnavailable, Msg: "down"}
	for i := 0; i < 2; i++ {
		b.Record("c1", down)
	}
	if ok, _ := b.Allow("c1"); !ok {
		t.Fatal("two failures must not open the circuit")
	}
	b.Record("c1", provider.Permanent("bad sql", errors.New("x")))
	if ok, _ := b.Allow("c1"); !ok {
		t.Fatal("permanent errors say nothing about availability")
	}
	b.Record("c1", down)
	ok, wait := b.Allow("c1")
	if ok || wait != 30*time.Second {
		t.Fatalf("third failure must open: %v %v", ok, wait)
	}
	if ok, _ := b.Allow("c2"); !ok {
		t.Fatal("circuits are per connection")
	}
	now = now.Add(31 * time.Second)
	if ok, _ := b.Allow("c1"); !ok {
		t.Fatal("half-open must allow one probe")
	}
	if ok, _ := b.Allow("c1"); ok {
		t.Fatal("only one probe at a time")
	}
	b.Record("c1", down)
	if ok, _ := b.Allow("c1"); ok {
		t.Fatal("failed probe re-opens")
	}
	now = now.Add(31 * time.Second)
	b.Allow("c1")
	b.Record("c1", nil)
	if ok, _ := b.Allow("c1"); !ok || len(b.Open()) != 0 {
		t.Fatal("successful probe closes")
	}
}
