package jaeger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

func id(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func span(trace, sid, parent, name string, kind int) map[string]any {
	now := time.Now().UnixNano()
	return map[string]any{"traceId": trace, "spanId": sid, "parentSpanId": parent, "name": name, "kind": kind,
		"startTimeUnixNano": strconv.FormatInt(now-int64(5*time.Millisecond), 10), "endTimeUnixNano": strconv.FormatInt(now, 10)}
}

func resource(svc string, spans ...any) map[string]any {
	return map[string]any{"resource": map[string]any{"attributes": []any{map[string]any{"key": "service.name", "value": map[string]any{"stringValue": svc}}}},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "test"}, "spans": spans}}}
}

func TestLiveJaeger(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_JAEGER", "scripts/test-targets.sh observability")
	otlp := providertest.Env(t, "AETHER_TEST_OTLP", "scripts/test-targets.sh observability")
	conn := provider.Connection{ID: "j", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 30 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	suffix := fmt.Sprint(time.Now().UnixNano() % 1e6)
	front, back := "web-"+suffix, "orders-"+suffix
	oc, _ := restclient.New(otlp, true)
	trace, root, child := id(16), id(8), id(8)
	body := map[string]any{"resourceSpans": []any{
		resource(front, span(trace, root, "", "GET /checkout", 2), span(trace, id(8), root, "POST orders", 3)),
		resource(back, span(trace, child, root, "POST /orders", 2)),
	}}
	if _, err := oc.Do(ctx, "POST", "/v1/traces", body, nil); err != nil {
		t.Fatalf("otlp export: %v", err)
	}
	var ok bool
	for i := 0; i < 40 && !ok; i++ {
		obs, n := providertest.Discover(t, p, conn)
		if n["jaeger.instance"] != 1 {
			t.Fatalf("discovered %v", n)
		}
		var hasOps bool
		for _, e := range obs.Entities {
			if e.Name == front {
				ops, _ := e.Attrs["operations"].([]string)
				hasOps = len(ops) == 2
			}
		}
		for _, r := range obs.Relationships {
			ok = ok || (hasOps && r.Type == "calls" && r.SrcRef == "jaeger://"+obs.Entities[0].Name+"/service/"+front && r.DstRef == "jaeger://"+obs.Entities[0].Name+"/service/"+back)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ok {
		t.Fatal("call graph web -> orders not discovered")
	}
}
