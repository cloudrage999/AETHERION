package redfish

import (
	"context"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveRedfish runs against the DMTF Redfish mockup server. The mockup stores PATCHes but
// only acknowledges power actions, so the power cycle must end in verification_failed: the
// provider reports what the BMC shows, not what it was asked to do.
func TestLiveRedfish(t *testing.T) {
	p := New()
	p.PowerWait = 3 * time.Second
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_REDFISH", "scripts/test-targets.sh infra")
	conn := provider.Connection{ID: "bmc", Config: map[string]any{"url": base, "allow_http": true, "user": "operator"}, Secret: "unused-by-mockup"}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 30 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	if err := p.ValidateConfig(map[string]any{"url": "http://bmc"}); err == nil {
		t.Fatal("plain http must need allow_http")
	}
	if err := p.ValidateConfig(map[string]any{"url": "https://bmc", "ca_cert": "nope"}); err == nil {
		t.Fatal("a bad CA bundle must be refused")
	}

	obs, n := providertest.Discover(t, p, conn)
	if n["redfish.service"] != 1 || n["redfish.system"] < 1 || n["redfish.chassis"] < 1 || n["redfish.manager"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var sysID string
	for _, e := range obs.Entities {
		if e.Type == "redfish.system" {
			sysID = e.Name
			if e.ObservedState["power_state"] == "" || e.Attrs["serial"] == "" {
				t.Fatalf("system: %+v", e)
			}
		}
	}
	rels := map[string]int{}
	for _, r := range obs.Relationships {
		rels[r.Type]++
	}
	if rels["manages"] < 1 || rels["houses"] < 1 {
		t.Fatalf("relationships: %v", rels)
	}

	providertest.Refused(t, p, conn, "redfish.set_boot_override", map[string]any{"system": sysID, "target": "Floppy"})
	providertest.Refused(t, p, conn, "redfish.set_boot_override", map[string]any{"system": "../Managers", "target": "Hdd"})
	providertest.Refused(t, p, conn, "redfish.power", map[string]any{"system": sysID, "reset_type": "Explode"})
	pl, _ := providertest.Cycle(t, p, conn, "redfish.set_boot_override", map[string]any{"system": sysID, "target": "Hdd", "enabled": "Continuous"}, provider.Verified)
	if pl.Facts["previous_target"] == nil || len(pl.Warnings) == 0 {
		t.Fatalf("boot plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "redfish.set_boot_override", map[string]any{"system": sysID, "target": "Hdd", "enabled": "Continuous"}); !pl.Noop {
		t.Fatal("the same override again is a noop")
	}
	providertest.Cycle(t, p, conn, "redfish.set_boot_override", map[string]any{"system": sysID, "target": "Pxe", "enabled": "Once"}, provider.Verified)

	// Powering on a machine that is on is a noop; ForceOff is accepted by the mockup, which
	// never changes PowerState, so it is not verified.
	if pl := providertest.Plan(t, p, conn, "redfish.power", map[string]any{"system": sysID, "reset_type": "On"}); !pl.Noop {
		t.Fatalf("On while on: %+v", pl)
	}
	pl, vr := providertest.Cycle(t, p, conn, "redfish.power", map[string]any{"system": sysID, "reset_type": "ForceOff"}, provider.VerifyFailed)
	if pl.Facts["expected_power_state"] != "Off" || len(pl.Warnings) == 0 || vr.Checks[0].Passed {
		t.Fatalf("power: %+v %+v", pl, vr)
	}
}
