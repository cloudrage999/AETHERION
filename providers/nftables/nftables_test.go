package nftables

import (
	"context"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	"github.com/aetherion/aetherion/pkg/provider/sshexec"
)

func TestPolicy(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	hk := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0sZyK0P5tX8cS3L8x4w2N9m2s3b5qK9uN3J2kq8xL"
	for _, c := range []map[string]any{{"host": "h", "user": "u"}, {"host": "h", "user": "u", "host_key": hk, "table": "filter; flush ruleset"},
		{"host": "h", "user": "u", "host_key": hk, "state_dir": "/var/../etc"}, {"host": "h", "user": "u", "host_key": hk, "confirm_seconds": 1}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	rule := func(m map[string]any) map[string]any {
		return map[string]any{"input": map[string]any{"policy": "drop", "rules": []any{m}}}
	}
	for _, bad := range []any{nil, map[string]any{"prerouting": map[string]any{"policy": "drop"}},
		map[string]any{"input": map[string]any{"policy": "reject"}},
		rule(map[string]any{"proto": "icmp", "ports": []any{22}, "action": "accept"}),
		rule(map[string]any{"proto": "tcp", "ports": []any{"70000"}, "action": "accept"}),
		rule(map[string]any{"proto": "tcp", "ports": []any{"90-80"}, "action": "accept"}),
		rule(map[string]any{"proto": "tcp", "sources": []any{"10.0.0.0/8; flush ruleset"}, "action": "accept"}),
		rule(map[string]any{"proto": "tcp", "action": "accept", "comment": `x" ; flush ruleset; "`}),
		rule(map[string]any{"proto": "tcp", "sources": []any{"10.0.0.0/8"}, "destinations": []any{"fd00::1"}, "action": "accept"}),
		rule(map[string]any{"proto": "tcp", "action": "masquerade"}),
		map[string]any{"input": map[string]any{"policy": "drop", "rules": []any{map[string]any{"proto": "tcp", "ports": []any{22}, "action": "accept"}, map[string]any{"proto": "tcp", "ports": []any{"22"}, "action": "accept"}}}},
	} {
		if _, err := parsePolicy(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	pol, err := parsePolicy(map[string]any{"input": map[string]any{"policy": "drop", "rules": []any{
		map[string]any{"proto": "tcp", "ports": []any{22, "8000-8100"}, "sources": []any{"10.0.0.0/8", "2001:db8::/32"}, "action": "accept", "comment": "admin"},
		map[string]any{"proto": "tcp", "ports": []any{443}, "action": "accept"},
		map[string]any{"proto": "icmp", "action": "accept"}}}})
	if err != nil {
		t.Fatal(err)
	}
	s := pol.script("aetherion")
	for _, want := range []string{"table inet aetherion\ndelete table inet aetherion\n", "policy drop;", "ct state established,related accept",
		"ip saddr 10.0.0.0/8 tcp dport { 22, 8000-8100 } accept comment \"aeth:", "ip6 saddr 2001:db8::/32 tcp dport { 22, 8000-8100 } accept", " admin\"",
		"tcp dport 443 accept", "meta l4proto icmp accept"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// One rule per address family, base rules first, in order.
	if e := pol["input"].expected("input"); len(e.Rules) != 3+4 {
		t.Fatalf("expected rules: %v", e.Rules)
	}
	in := pol["input"]
	a := netip.MustParseAddr
	if ok, why := in.admits(a("10.1.2.3"), a("10.9.9.9"), 22); !ok {
		t.Fatalf("admin ssh refused: %s", why)
	}
	if ok, why := in.admits(a("192.168.1.5"), a("10.9.9.9"), 22); ok || why != "chain policy drop" {
		t.Fatalf("outsider ssh: %v %s", ok, why)
	}
	if ok, _ := in.admits(a("192.168.1.5"), a("10.9.9.9"), 443); !ok {
		t.Fatal("https refused")
	}
}

func TestLiveFirewall(t *testing.T) {
	addr := providertest.Env(t, "AETHER_TEST_FIREWALL_ADDR", "scripts/test-targets.sh firewall")
	hk, err := os.ReadFile(providertest.Env(t, "AETHER_TEST_FIREWALL_HOST_KEY", "scripts/test-targets.sh firewall"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(providertest.Env(t, "AETHER_TEST_SSH_CLIENT_KEY", "scripts/test-targets.sh firewall"))
	if err != nil {
		t.Fatal(err)
	}
	h, ps, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(ps)
	conn := provider.Connection{ID: "fw", Secret: string(key), Config: map[string]any{"host": h, "port": port, "user": "aeth", "host_key": string(hk), "confirm_seconds": 8}}
	p := New()
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "nftables.remove_policy"})
	})
	_, _ = p.Apply(ctx, conn, provider.ChangeRequest{Operation: "nftables.remove_policy"})

	ssh := map[string]any{"proto": "tcp", "ports": []any{port}, "action": "accept", "comment": "management"}
	web := func(action string) map[string]any {
		return map[string]any{"proto": "tcp", "ports": []any{28080}, "action": action, "comment": "web"}
	}
	policy := func(rules ...any) map[string]any {
		return map[string]any{"policy": map[string]any{"input": map[string]any{"policy": "drop", "rules": rules}}}
	}

	// A default-drop policy without a rule for the management port is refused before anything changes.
	providertest.Refused(t, p, conn, "nftables.apply_policy", policy(web("accept")))
	// Allow SSH and the web port: both answer.
	opened := policy(ssh, web("accept"))
	opened["expect"] = []any{map[string]any{"port": 28080, "open": true}}
	pl, _ := providertest.Cycle(t, p, conn, "nftables.apply_policy", opened, provider.Verified)
	if pl.Noop || len(pl.Changes) != 1 || !strings.Contains(pl.Changes[0].Detail, "create chain input with policy drop") {
		t.Fatalf("first plan: %+v", pl)
	}
	if again := providertest.Plan(t, p, conn, "nftables.apply_policy", opened); !again.Noop {
		t.Fatalf("re-plan not a no-op: %+v", again.Changes)
	}
	// Close the web port: the plan names exactly the swapped rule, and the port stops answering.
	closed := policy(ssh, web("drop"))
	closed["expect"] = []any{map[string]any{"port": 28080, "open": false}}
	pl, _ = providertest.Cycle(t, p, conn, "nftables.apply_policy", closed, provider.Verified)
	if d := pl.Changes[0].Detail; !strings.Contains(d, "add to input: tcp dport 28080 drop") || !strings.Contains(d, "remove from input: aeth:") || strings.Contains(d, "2227 accept") {
		t.Fatalf("diff: %s", d)
	}
	// Verification catches drift: a rule added on the host outside AETHERION.
	s, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.exec(ctx, "sudo -n nft add rule inet aetherion input tcp dport 9999 accept"); err != nil {
		t.Fatal(err)
	}
	s.close()
	if vr, err := p.Verify(ctx, conn, provider.ChangeRequest{Operation: "nftables.apply_policy", Params: closed}); err != nil || vr.Outcome != provider.VerifyFailed {
		t.Fatalf("drift verified: %+v %v", vr, err)
	}
	if pl := providertest.Plan(t, p, conn, "nftables.apply_policy", closed); !strings.Contains(pl.Changes[0].Detail, "a rule not created by AETHERION") {
		t.Fatalf("drift plan: %+v", pl.Changes)
	}
	providertest.Cycle(t, p, conn, "nftables.apply_policy", closed, provider.Verified)

	// A change that cuts the management path is rolled back by the host itself. The hook
	// simulates it by dropping the SSH port in the new table before the confirming connection.
	p.afterApply = func(ctx context.Context, s *sshexec.Session) {
		_, _, _, _ = s.Run(ctx, "sudo -n nft insert rule inet aetherion input tcp dport "+strconv.Itoa(port)+" drop")
	}
	start := time.Now()
	_, err = p.Apply(ctx, conn, provider.ChangeRequest{Operation: "nftables.apply_policy", Params: opened})
	p.afterApply = nil
	if err == nil || !strings.Contains(err.Error(), "rolled it back") || !strings.Contains(err.Error(), "previous table is back") {
		t.Fatalf("lockout not rolled back: %v", err)
	}
	if time.Since(start) < 8*time.Second {
		t.Fatal("rollback reported before the confirmation window")
	}
	// The host is reachable again and holds the previous (closed) policy.
	if vr, err := p.Verify(ctx, conn, provider.ChangeRequest{Operation: "nftables.apply_policy", Params: closed}); err != nil || vr.Outcome != provider.Verified {
		t.Fatalf("after rollback: %+v %v", vr, err)
	}

	obs, n := providertest.Discover(t, p, conn)
	if n["nftables.table"] < 1 || n["nftables.chain"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "nftables.table" && e.Attrs["managed"] == true && e.ObservedState["rules_not_from_aetherion"] != 0 {
			t.Fatalf("managed table: %v", e.ObservedState)
		}
	}
	providertest.Cycle(t, p, conn, "nftables.remove_policy", map[string]any{}, provider.Verified)
	if !reachable(ctx, h, 28080) {
		t.Fatal("web port closed after removing the policy")
	}
	bad := conn
	bad.Config = map[string]any{"host": h, "port": port, "user": "aeth", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0sZyK0P5tX8cS3L8x4w2N9m2s3b5qK9uN3J2kq8xL"}
	if err := p.Health(ctx, bad); err == nil {
		t.Fatal("host key mismatch accepted")
	}
}
