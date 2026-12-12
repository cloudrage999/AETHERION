package grafana

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveGrafana(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_GRAFANA", "scripts/test-targets.sh observability")
	conn := provider.Connection{ID: "g", Config: map[string]any{"url": base, "allow_http": true, "user": "admin"}, Secret: providertest.Env(t, "AETHER_TEST_GRAFANA_PASSWORD", "")}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 60 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = "wrong"
	providertest.AuthRefused(t, p, bad)
	uid := fmt.Sprintf("aeth-%d", time.Now().UnixNano()%1e9)
	model := map[string]any{"tags": []any{"aetherion"}, "panels": []any{map[string]any{"type": "timeseries", "title": "Requests", "gridPos": map[string]any{"x": 0, "y": 0, "w": 12, "h": 8}}}}
	params := map[string]any{"uid": uid, "title": "Checkout service", "model": model}
	providertest.Refused(t, p, conn, "grafana.upsert_dashboard", map[string]any{"uid": "bad uid!", "title": "x"})
	pl, _ := providertest.Cycle(t, p, conn, "grafana.upsert_dashboard", params, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "grafana.upsert_dashboard", params); !pl.Noop {
		t.Fatalf("unchanged model must be a noop: %+v", pl)
	}
	model["panels"] = append(model["panels"].([]any), map[string]any{"type": "stat", "title": "Errors", "gridPos": map[string]any{"x": 12, "y": 0, "w": 12, "h": 8}})
	pl, _ = providertest.Cycle(t, p, conn, "grafana.upsert_dashboard", params, provider.Verified)
	if pl.Changes[0].Action != "update" {
		t.Fatalf("plan: %+v", pl)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["grafana.dashboard"] < 1 || n["grafana.instance"] != 1 {
		t.Fatalf("discovered %v", n)
	}
	found := false
	for _, e := range obs.Entities {
		found = found || (e.Type == "grafana.dashboard" && e.Attrs["uid"] == uid)
	}
	if !found {
		t.Fatal("dashboard not discovered")
	}
	// A second dashboard with the same title would make Grafana overwrite the first one, so
	// it is refused at plan time instead.
	if _, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "grafana.upsert_dashboard", Params: map[string]any{"uid": uid + "-b", "title": "Checkout service " + uid}}); err != nil {
		t.Fatalf("unique title refused: %v", err)
	}
	params["title"] = "Checkout service " + uid
	providertest.Cycle(t, p, conn, "grafana.upsert_dashboard", params, provider.Verified)
	_, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "grafana.upsert_dashboard", Params: map[string]any{"uid": uid + "-b", "title": "Checkout service " + uid}})
	if err == nil || !strings.Contains(err.Error(), uid) {
		t.Fatalf("title clash not refused: %v", err)
	}
	pl, _ = providertest.Cycle(t, p, conn, "grafana.delete_dashboard", map[string]any{"uid": uid}, provider.Verified)
	if pl.Facts["model"] == nil {
		t.Fatal("delete plan keeps the model")
	}
}
