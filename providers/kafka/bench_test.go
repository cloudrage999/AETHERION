package kafka

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// TestLiveBench runs the broker workloads (CAP-NEX-031).
func TestLiveBench(t *testing.T) {
	addr := os.Getenv("AETHER_TEST_KAFKA")
	if addr == "" {
		t.Skip("AETHER_TEST_KAFKA not set (scripts/test-targets.sh data)")
	}
	conn := provider.Connection{Config: map[string]any{"brokers": []any{addr}}}
	ctx := context.Background()
	topic := "bench-" + time.Now().UTC().Format("150405.000")
	cl, _ := kgo.NewClient(kgo.SeedBrokers(addr))
	defer cl.Close()
	adm := kadm.NewClient(cl)
	if _, err := adm.CreateTopics(ctx, 2, 1, nil, topic, "orders-not-bench"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = adm.DeleteTopics(ctx, topic, "orders-not-bench") }()
	p := New()
	res, err := p.Bench(ctx, conn, bench.Request{Workload: "produce", DurationS: 1, Concurrency: 2, Params: map[string]any{"topic": topic, "size_bytes": 512}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Operations < 10 || res.Errors != 0 || res.Metrics["mb_per_s"] <= 0 {
		t.Fatalf("produce: %+v", res)
	}
	if md, err := p.Bench(ctx, conn, bench.Request{Workload: "metadata", DurationS: 1, Concurrency: 1}); err != nil || md.Operations < 10 {
		t.Fatalf("metadata: %+v %v", md, err)
	}
	if _, err := p.Bench(ctx, conn, bench.Request{Workload: "produce", DurationS: 1, Params: map[string]any{"topic": "orders-not-bench"}}); err == nil {
		t.Fatal("real topics are never written")
	}
}
