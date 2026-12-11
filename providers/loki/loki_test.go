package loki

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

func TestLiveLoki(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_LOKI", "scripts/test-targets.sh observability")
	conn := provider.Connection{ID: "loki", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	svc := fmt.Sprintf("payments-%d", time.Now().UnixNano()%1e6)
	rc, _ := restclient.New(base, true)
	push := func() error {
		ts := strconv.FormatInt(time.Now().UnixNano(), 10)
		_, err := rc.Do(ctx, "POST", "/loki/api/v1/push", map[string]any{"streams": []any{
			map[string]any{"stream": map[string]string{"service_name": svc, "level": "error"}, "values": [][2]string{{ts, "payment declined: card expired"}}},
			map[string]any{"stream": map[string]string{"service_name": svc, "level": "info"}, "values": [][2]string{{ts, "payment accepted"}}},
		}}, nil)
		return err
	}
	for i := 0; ; i++ { // Loki needs ~15s after start before the ingester accepts writes
		if err := p.Health(ctx, conn); err == nil && push() == nil {
			break
		} else if i > 90 {
			t.Fatalf("loki not ready: %v", err)
		}
		time.Sleep(time.Second)
	}
	var found bool
	for i := 0; i < 30 && !found; i++ {
		obs, n := providertest.Discover(t, p, conn)
		if n["loki.instance"] != 1 {
			t.Fatalf("discovered %v", n)
		}
		for _, e := range obs.Entities {
			if e.Type == "loki.log_stream" && e.Name == svc {
				found = e.ObservedState["streams"] == 2
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !found {
		t.Fatal("service stream not discovered")
	}
	lines, err := Query(ctx, conn, `{service_name="`+svc+`", level="error"}`, time.Hour, 10)
	if err != nil || len(lines) != 1 || lines[0].Text != "payment declined: card expired" {
		t.Fatalf("query: %v %+v", err, lines)
	}
	if _, err := Query(ctx, conn, `count_over_time({service_name="`+svc+`"}[5m])`, time.Hour, 10); err == nil {
		t.Fatal("metric queries are refused")
	}
	if _, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "loki.anything"}); err == nil {
		t.Fatal("read-only")
	}
}
