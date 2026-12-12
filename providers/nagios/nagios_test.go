package nagios

import (
	"context"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveNagios(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_NAGIOS", "scripts/test-targets.sh infra")
	conn := provider.Connection{ID: "nagios", Config: map[string]any{"url": base, "allow_http": true}, Secret: providertest.Env(t, "AETHER_TEST_NAGIOS_PASSWORD", "")}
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
	bad.Secret = "wrong-password"
	providertest.AuthRefused(t, p, bad)
	if err := p.ValidateConfig(map[string]any{"url": base}); err == nil {
		t.Fatal("plain http accepted without allow_http")
	}
	if err := p.ValidateConfig(map[string]any{"url": base, "allow_http": true, "date_format": "klingon"}); err == nil {
		t.Fatal("unknown date format accepted")
	}

	stamp := time.Now().UTC().Format("150405")
	comment := "aeth release " + stamp
	hostDT := map[string]any{"host": "localhost", "duration_minutes": 30, "comment": comment}
	providertest.Refused(t, p, conn, "nagios.schedule_downtime", map[string]any{"host": "localhost", "duration_minutes": 30})
	providertest.Refused(t, p, conn, "nagios.schedule_downtime", map[string]any{"host": "localhost", "duration_minutes": 60 * 24 * 30, "comment": "x"})
	providertest.Refused(t, p, conn, "nagios.schedule_downtime", map[string]any{"host": "localhost", "duration_minutes": 30, "comment": "a;b"})
	if err := providertest.Refused(t, p, conn, "nagios.schedule_downtime", map[string]any{"host": "no-such-host", "duration_minutes": 30, "comment": "x"}); provider.Normalize(err).Code != provider.CodeNotFound {
		t.Fatalf("unknown host: %v", err)
	}
	pl, vr := providertest.Cycle(t, p, conn, "nagios.schedule_downtime", hostDT, provider.Verified)
	if pl.Facts["current_state"] == nil || len(pl.Warnings) == 0 || len(vr.Checks) != 2 {
		t.Fatalf("downtime: %+v %+v", pl, vr)
	}
	if pl := providertest.Plan(t, p, conn, "nagios.schedule_downtime", hostDT); !pl.Noop {
		t.Fatal("an active downtime with the same comment is a noop")
	}
	// A service downtime alongside.
	svcDT := map[string]any{"host": "localhost", "service": "Current Load", "duration_minutes": 15, "comment": comment}
	providertest.Cycle(t, p, conn, "nagios.schedule_downtime", svcDT, provider.Verified)

	obs, n := providertest.Discover(t, p, conn)
	if n["nagios.server"] != 1 || n["nagios.host"] < 1 || n["nagios.service"] < 3 || n["nagios.downtime"] < 2 {
		t.Fatalf("discovered %v", n)
	}
	sup := 0
	for _, r := range obs.Relationships {
		if r.Type == "suppresses" {
			sup++
		}
	}
	if sup < 2 {
		t.Fatalf("downtime relationships: %d", sup)
	}

	providertest.Cycle(t, p, conn, "nagios.cancel_downtime", map[string]any{"host": "localhost", "service": "Current Load", "comment": comment}, provider.Verified)
	providertest.Cycle(t, p, conn, "nagios.cancel_downtime", map[string]any{"host": "localhost", "comment": comment}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "nagios.cancel_downtime", map[string]any{"host": "localhost", "comment": comment}); !pl.Noop {
		t.Fatal("cancelling an absent downtime is a noop")
	}

	pl, _ = providertest.Cycle(t, p, conn, "nagios.set_host_notifications", map[string]any{"host": "localhost", "enabled": false}, provider.Verified)
	if pl.Facts["previous_enabled"] != true || len(pl.Warnings) == 0 {
		t.Fatalf("disable notifications: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "nagios.set_host_notifications", map[string]any{"host": "localhost", "enabled": true}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "nagios.set_host_notifications", map[string]any{"host": "localhost", "enabled": true}); !pl.Noop {
		t.Fatal("already enabled is a noop")
	}
}
