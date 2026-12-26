package ssh

import (
	"context"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// TestLiveBench measures TCP connect and full SSH handshakes against the test host (CAP-NEX-031).
func TestLiveBench(t *testing.T) {
	conn := liveConn(t, map[string]any{})
	p := New()
	for w, rate := range map[string]int{"ssh_roundtrip": 0, "ssh_handshake": 5} {
		res, err := p.Bench(context.Background(), conn, bench.Request{Workload: w, DurationS: 2, Concurrency: 2, RatePerS: rate})
		if err != nil {
			t.Fatalf("%s: %v", w, err)
		}
		// A shared CI runner can drop the odd connection (CI run 48: 1 dial timeout in 10). The
		// benchmark reports errors; the test allows at most one in ten.
		if res.Operations < 2 || res.Errors*10 > res.Operations || res.LatencyMS.P50 <= 0 || res.Conditions.TargetVersion == "" {
			t.Fatalf("%s: %+v", w, res)
		}
		if res.Errors > 0 {
			t.Logf("%s: %d of %d operations failed: %v", w, res.Errors, res.Operations, res.ErrorSamples)
		}
	}
	if _, err := p.Bench(context.Background(), conn, bench.Request{Workload: "ping_flood", DurationS: 1}); err == nil {
		t.Fatal("unknown workload")
	}
	if _, err := p.Bench(context.Background(), conn, bench.Request{Workload: "ssh_handshake", DurationS: 1}); err == nil {
		t.Fatal("a closed handshake loop would trip sshd's throttling")
	}
}
