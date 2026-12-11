package tempo

import (
	"context"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	"github.com/aetherion/aetherion/pkg/tracing"
)

// TestLiveTempo exports spans with AETHERION's own OTLP exporter to Tempo and discovers them.
func TestLiveTempo(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_TEMPO", "scripts/test-targets.sh observability")
	otlp := providertest.Env(t, "AETHER_TEST_TEMPO_OTLP", "scripts/test-targets.sh observability")
	conn := provider.Connection{ID: "tempo", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 60 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	svc := fmt.Sprintf("billing-%d", time.Now().UnixNano()%1e6)
	tr, err := tracing.New(tracing.Config{Endpoint: otlp, ServiceName: svc, FlushEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	c2, root := tr.Start(ctx, "POST /invoices", tracing.KindServer)
	_, child := tr.Start(c2, "db.insert", tracing.KindClient)
	child.Fail("deadlock")
	child.End()
	root.End()
	tr.Shutdown()
	if sent, failed, _ := tr.Stats(); sent != 2 || failed != 0 {
		t.Fatalf("export: sent %d failed %d", sent, failed)
	}
	var ops []string
	for i := 0; i < 60 && len(ops) < 2; i++ {
		obs, n := providertest.Discover(t, p, conn)
		if n["tempo.instance"] != 1 {
			t.Fatalf("discovered %v", n)
		}
		for _, e := range obs.Entities {
			if e.Name == svc {
				ops, _ = e.Attrs["operations"].([]string)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if len(ops) != 2 || ops[0] != "POST /invoices" || ops[1] != "db.insert" {
		t.Fatalf("operations of %s: %v", svc, ops)
	}
	spans, err := Trace(ctx, conn, hex.EncodeToString(root.SC.TraceID[:]))
	if err != nil || len(spans) != 2 {
		t.Fatalf("trace: %v %+v", err, spans)
	}
	var errs int
	for _, s := range spans {
		if s.Error {
			errs++
		}
	}
	if errs != 1 {
		t.Fatalf("one failed span expected: %+v", spans)
	}
	if _, err := Trace(ctx, conn, "nothex"); err == nil {
		t.Fatal("bad ids refused")
	}
}
