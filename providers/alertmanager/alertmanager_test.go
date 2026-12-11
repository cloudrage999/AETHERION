package alertmanager

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

func TestLiveAlertmanager(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_ALERTMANAGER", "scripts/test-targets.sh observability")
	conn := provider.Connection{ID: "am", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 30 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	svc := fmt.Sprintf("checkout-%d", time.Now().UnixNano()%1e6)
	rc, _ := restclient.New(base, true)
	if _, err := rc.Do(ctx, "POST", "/api/v2/alerts", []map[string]any{{"labels": map[string]string{"alertname": "HighErrorRate", "service": svc, "severity": "page"},
		"startsAt": time.Now().UTC().Format(time.RFC3339)}}, nil); err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"matchers": map[string]any{"service": svc}, "duration_minutes": 30, "comment": "deploy window for " + svc}
	providertest.Refused(t, p, conn, "alertmanager.create_silence", map[string]any{"matchers": map[string]any{"service": svc}, "duration_minutes": 60 * 24 * 30, "comment": "too long"})
	providertest.Refused(t, p, conn, "alertmanager.create_silence", map[string]any{"matchers": map[string]any{"service": svc}, "duration_minutes": 30})
	var pl *provider.Plan
	for i := 0; ; i++ { // the alert is visible after Alertmanager's ingest
		pl = providertest.Plan(t, p, conn, "alertmanager.create_silence", params)
		if len(pl.Facts["muted_alerts"].([]string)) == 1 || i > 20 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if m := pl.Facts["muted_alerts"].([]string); len(m) != 1 || !strings.HasPrefix(m[0], "HighErrorRate") || len(pl.Warnings) == 0 {
		t.Fatalf("plan: %+v", pl)
	}
	_, vr := providertest.Cycle(t, p, conn, "alertmanager.create_silence", params, provider.Verified)
	id := strings.SplitN(vr.Checks[0].Detail, " ", 2)[0]
	if pl := providertest.Plan(t, p, conn, "alertmanager.create_silence", params); !pl.Noop || pl.Facts["silence_id"] != id {
		t.Fatalf("an identical active silence is a noop: %+v", pl)
	}
	var suppressed bool
	for i := 0; i < 20 && !suppressed; i++ {
		obs, n := providertest.Discover(t, p, conn)
		if n["alertmanager.instance"] != 1 || n["alertmanager.silence"] < 1 {
			t.Fatalf("discovered %v", n)
		}
		for _, e := range obs.Entities {
			if e.Type == "alertmanager.alert" && e.Attrs["labels"].(map[string]string)["service"] == svc {
				suppressed = e.ObservedState["state"] == "suppressed"
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !suppressed {
		t.Fatal("the alert is not shown as suppressed")
	}
	providertest.Cycle(t, p, conn, "alertmanager.expire_silence", map[string]any{"id": id}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "alertmanager.expire_silence", map[string]any{"id": id}); !pl.Noop {
		t.Fatal("expiring an expired silence is a noop")
	}
}
