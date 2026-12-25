package nfs

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	if _, err := parseConfig(map[string]any{"host": "h", "export": "relative"}); err == nil {
		t.Fatal("relative export accepted")
	}
	if _, err := parseConfig(map[string]any{"host": "h", "export": "/x", "nfs_port": 2049}); err == nil {
		t.Fatal("nfs_port without mount_port accepted")
	}
	for _, p := range []string{"", "/", "../etc", "a/../../b", "a//.hidden"} {
		if _, err := clean(p); err == nil {
			t.Fatalf("path %q accepted", p)
		}
	}
	if p, err := clean("/teams/payments/"); err != nil || p != "teams/payments" {
		t.Fatalf("clean: %q %v", p, err)
	}
	if _, err := parseMode("0777"); err == nil {
		t.Fatal("world-writable mode accepted")
	}
	if m, _ := parseMode("2770"); m != 0o2770 {
		t.Fatal("setgid mode")
	}
}

// TestLiveNFS runs against NFS-Ganesha 4.3 (NFSv3): export list and capacity, a nested share
// directory with owner and mode, a permission change, refusal to remove a non-empty
// directory, and removal.
func TestLiveNFS(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	host := providertest.Env(t, "AETHER_TEST_NFS", "scripts/test-targets.sh nfs")
	conn := provider.Connection{ID: "nfs", Config: map[string]any{"host": host, "export": "/export/data"}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	fixed := provider.Connection{ID: "nfs", Config: map[string]any{"host": host, "export": "/export/data", "nfs_port": 2049, "mount_port": 20048}}
	if err := p.Health(ctx, fixed); err != nil {
		t.Fatalf("fixed ports: %v", err)
	}
	bad := provider.Connection{ID: "nfs", Config: map[string]any{"host": host, "export": "/no/such/export"}}
	if err := p.Health(ctx, bad); err == nil {
		t.Fatal("unknown export is healthy")
	}
	base := fmt.Sprintf("aeth-%d", time.Now().UnixNano()%1e6)
	dir := base + "/payments"
	t.Cleanup(func() { _ = exec.Command("docker", "exec", "aeth-nfs", "rm", "-rf", "/export/data/"+base).Run() })
	providertest.Refused(t, p, conn, "nfs.create_dir", map[string]any{"path": "../etc"})
	providertest.Refused(t, p, conn, "nfs.create_dir", map[string]any{"path": dir, "mode": "0777"})
	pl, _ := providertest.Cycle(t, p, conn, "nfs.create_dir", map[string]any{"path": dir, "mode": "2770", "uid": 1001, "gid": 2001}, provider.Verified)
	if len(pl.Changes) != 2 || len(pl.Statements) != 3 {
		t.Fatalf("plan: %+v", pl)
	}
	// The server's own view agrees.
	out, err := exec.Command("docker", "exec", "aeth-nfs", "stat", "-c", "%a %u %g", "/export/data/"+dir).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "2770 1001 2001" {
		t.Fatalf("server stat: %s %v", out, err)
	}
	if pl := providertest.Plan(t, p, conn, "nfs.create_dir", map[string]any{"path": dir, "mode": "2770", "uid": 1001, "gid": 2001}); !pl.Noop {
		t.Fatal("existing directory is a noop")
	}
	providertest.Refused(t, p, conn, "nfs.create_dir", map[string]any{"path": dir, "mode": "0700"})
	pl, _ = providertest.Cycle(t, p, conn, "nfs.set_permissions", map[string]any{"path": dir, "mode": "0750", "gid": 2002}, provider.Verified)
	if pl.Facts["previous_mode"] != "2770" || pl.Facts["previous_gid"] != uint32(2001) {
		t.Fatalf("previous: %+v", pl.Facts)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["nfs.server"] != 1 || n["nfs.export"] < 1 || n["nfs.directory"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var capacity, top bool
	for _, e := range obs.Entities {
		if e.Type == "nfs.export" && e.Name == "/export/data" {
			capacity = e.ObservedState["total_bytes"] != nil && e.ObservedState["total_bytes"].(uint64) > 0
		}
		if e.Type == "nfs.directory" && e.Name == "/export/data/"+base {
			top = true
		}
	}
	if !capacity || !top {
		t.Fatalf("capacity %v top %v: %+v", capacity, top, obs.Entities)
	}
	providertest.Refused(t, p, conn, "nfs.remove_dir", map[string]any{"path": base}) // holds payments
	providertest.Cycle(t, p, conn, "nfs.remove_dir", map[string]any{"path": dir}, provider.Verified)
	providertest.Cycle(t, p, conn, "nfs.remove_dir", map[string]any{"path": base}, provider.Verified)
}
