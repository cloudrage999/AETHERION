package ipmi

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveIPMI runs against OpenIPMI's BMC simulator over IPMI 2.0 LAN (RMCP+). The simulated
// host really changes power state and boot device, so power actions are verified end to end.
// A BMC that never acts is covered by holding the host's power state fixed.
func TestLiveIPMI(t *testing.T) {
	p := New()
	p.PowerWait = 4 * time.Second
	providertest.Describe(t, p)
	addr := providertest.Env(t, "AETHER_TEST_IPMI", "scripts/test-targets.sh ipmi")
	host, port, _ := net.SplitHostPort(addr)
	pn, _ := strconv.Atoi(port)
	state := os.Getenv("AETHER_TEST_IPMI_STATE")
	conn := provider.Connection{ID: "bmc", Config: map[string]any{"host": host, "port": pn, "user": "operator", "cipher_suite": 3}, Secret: os.Getenv("AETHER_TEST_IPMI_PASSWORD")}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatalf("health: %v", err)
	}

	for _, bad := range []map[string]any{{"host": "", "user": "operator"}, {"host": "bmc", "user": "a-user-name-longer-than-16"}, {"host": "bmc", "user": "operator", "cipher_suite": 1}, {"host": "bmc", "user": "operator", "port": 70000}} {
		if err := p.ValidateConfig(bad); err == nil {
			t.Errorf("config %v accepted", bad)
		}
	}
	wrong := conn
	wrong.Secret = "not-the-password"
	if err := p.Health(ctx, wrong); err == nil || provider.Normalize(err).Class != provider.ClassPermanent || strings.Contains(err.Error(), "not-the-password") {
		t.Fatalf("wrong password: %v", err)
	}
	// The worker egress policy is checked before any UDP packet is sent.
	netguard.Install(&netguard.Policy{Deny: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	err := p.Health(ctx, conn)
	netguard.Install(nil)
	if err == nil || !strings.Contains(err.Error(), "egress") {
		t.Fatalf("egress policy not applied: %v", err)
	}

	_, n := providertest.Discover(t, p, conn)
	if n["ipmi.bmc"] != 1 || n["ipmi.chassis"] != 1 {
		t.Fatalf("discovered %v", n)
	}
	obs, _ := p.Discover(ctx, conn)
	for _, e := range obs.Entities {
		if e.Type == "ipmi.bmc" && (e.Attrs["ipmi_version"] != "2.0" || e.ObservedState["sel_free_bytes"] == nil) {
			t.Fatalf("bmc: %+v", e)
		}
		if e.Type == "ipmi.chassis" && e.ObservedState["power_state"] != "on" {
			t.Fatalf("chassis: %+v", e)
		}
	}

	providertest.Refused(t, p, conn, "ipmi.power", map[string]any{"action": "explode"})
	providertest.Refused(t, p, conn, "ipmi.set_boot_device", map[string]any{"device": "floppy"})

	// Boot device: set, read back, and a repeat is a noop.
	pl, _ := providertest.Cycle(t, p, conn, "ipmi.set_boot_device", map[string]any{"device": "pxe"}, provider.Verified)
	if pl.Facts["previous_device"] == nil {
		t.Fatalf("boot plan: %+v", pl)
	}
	if b, _ := os.ReadFile(filepath.Join(state, "boot")); strings.TrimSpace(string(b)) != "pxe" {
		t.Fatalf("simulated host boot device: %q", b)
	}
	if pl := providertest.Plan(t, p, conn, "ipmi.set_boot_device", map[string]any{"device": "pxe"}); !pl.Noop {
		t.Fatalf("same device again: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "ipmi.set_boot_device", map[string]any{"device": "disk", "persistent": true}, provider.Verified)

	// Power: on while on is a noop; off is verified; cycle needs the machine on; on is verified.
	if pl := providertest.Plan(t, p, conn, "ipmi.power", map[string]any{"action": "on"}); !pl.Noop {
		t.Fatalf("on while on: %+v", pl)
	}
	pl, vr := providertest.Cycle(t, p, conn, "ipmi.power", map[string]any{"action": "off"}, provider.Verified)
	if pl.Facts["expected_power_state"] != "off" || len(pl.Warnings) == 0 || !vr.Checks[0].Passed {
		t.Fatalf("off: %+v %+v", pl, vr)
	}
	if b, _ := os.ReadFile(filepath.Join(state, "power")); strings.TrimSpace(string(b)) != "0" {
		t.Fatalf("simulated host power: %q", b)
	}
	providertest.Refused(t, p, conn, "ipmi.power", map[string]any{"action": "cycle"})
	providertest.Cycle(t, p, conn, "ipmi.power", map[string]any{"action": "on"}, provider.Verified)
	providertest.Cycle(t, p, conn, "ipmi.power", map[string]any{"action": "reset"}, provider.Verified)

	// A BMC that acknowledges power down while its host stays on is not reported as success
	// (the simulated host ignores power commands while the "frozen" file exists).
	frozen := filepath.Join(state, "frozen")
	_ = os.WriteFile(frozen, nil, 0o644)
	defer os.Remove(frozen)
	_, vr = providertest.Cycle(t, p, conn, "ipmi.power", map[string]any{"action": "off"}, provider.VerifyFailed)
	if vr.Checks[0].Passed || !strings.Contains(vr.Checks[0].Detail, "power on") {
		t.Fatalf("stuck host: %+v", vr)
	}
}
