package ssh

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestConfigAndPaths(t *testing.T) {
	if _, err := parseConfig(map[string]any{"host": "h", "user": "u"}); err == nil || !strings.Contains(err.Error(), "host_key") {
		t.Fatalf("an unpinned host key must be refused: %v", err)
	}
	c := config{allowed: []string{"/srv/app"}}
	for p, ok := range map[string]bool{"/srv/app/x.conf": true, "/srv/app/../etc/passwd": false, "/srv/application": false, "/srv/app": false,
		"/srv/app/x" + BackupSuffix: false, "/etc/passwd": false, "/srv/app/a b": false} {
		if c.pathAllowed(p) != ok {
			t.Errorf("pathAllowed(%q) != %v", p, ok)
		}
	}
	if quote("it's") != `'it'\''s'` {
		t.Fatal(quote("it's"))
	}
	if a, p := parseProcAddr("0100007F:1F90"); a != "127.0.0.1" || p != 8080 {
		t.Fatalf("proc addr: %s %d", a, p)
	}
}

func liveConn(t *testing.T, cfg map[string]any) provider.Connection {
	addr := os.Getenv("AETHER_TEST_SSH_ADDR")
	if addr == "" {
		t.Skip("AETHER_TEST_SSH_ADDR not set (run scripts/test-targets.sh sshd)")
	}
	key, err := os.ReadFile(os.Getenv("AETHER_TEST_SSH_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	hk, err := os.ReadFile(os.Getenv("AETHER_TEST_SSH_HOST_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	h, port, _ := strings.Cut(addr, ":")
	pn, _ := strconv.Atoi(port)
	cfg["host"], cfg["port"], cfg["user"], cfg["host_key"] = h, pn, os.Getenv("AETHER_TEST_SSH_USER"), string(hk)
	return provider.Connection{ID: "sshd", Config: cfg, Secret: string(key)}
}

func TestLiveHost(t *testing.T) {
	dir := fmt.Sprintf("/config/aeth-test-%d", time.Now().UnixNano()) // unique: a target that outlives an interrupted run keeps old files
	conn := liveConn(t, map[string]any{"allowed_paths": []any{dir}, "allowed_commands": []any{"mkdir -p " + dir, "test -f " + dir + "/app.conf", "false"}})
	p := New()
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatalf("health: %v", err)
	}
	// A different pinned host key is refused.
	wrong := conn
	wrong.Config = map[string]any{}
	for k, v := range conn.Config {
		wrong.Config[k] = v
	}
	wrong.Config["host_key"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	if err := p.Health(ctx, wrong); err == nil || !strings.Contains(err.Error(), "different host key") {
		t.Fatalf("host key mismatch must be refused: %v", err)
	}

	run := func(op string, params map[string]any, want string) *provider.Plan {
		t.Helper()
		r := provider.ChangeRequest{Operation: op, Params: params}
		pl, err := p.Plan(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s plan: %v", op, err)
		}
		if _, err := p.Apply(ctx, conn, r); err != nil {
			t.Fatalf("%s apply: %v", op, err)
		}
		vr, err := p.Verify(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s verify: %v", op, err)
		}
		if vr.Outcome != want {
			t.Fatalf("%s: %s, want %s: %+v", op, vr.Outcome, want, vr.Checks)
		}
		return pl
	}
	// Commands: only allowlisted ones; without a verify command the outcome is inconclusive.
	if _, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "ssh.run_command", Params: map[string]any{"command": "rm -rf /"}}); err == nil {
		t.Fatal("a command outside the allowlist must be refused")
	}
	run("ssh.run_command", map[string]any{"command": "mkdir -p " + dir}, provider.Inconclusive)

	path := dir + "/app.conf"
	if _, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "ssh.write_file", Params: map[string]any{"path": "/etc/passwd", "content": "x"}}); err == nil {
		t.Fatal("paths outside allowed_paths must be refused")
	}
	pl := run("ssh.write_file", map[string]any{"path": path, "content": "listen = 8080\n", "mode": "0640"}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("create plan: %+v", pl.Changes)
	}
	run("ssh.run_command", map[string]any{"command": "mkdir -p " + dir, "verify_command": "test -f " + dir + "/app.conf"}, provider.Verified)
	r := provider.ChangeRequest{Operation: "ssh.write_file", Params: map[string]any{"path": path, "content": "listen = 8080\n", "mode": "0640"}}
	if pl, err := p.Plan(ctx, conn, r); err != nil || !pl.Noop {
		t.Fatalf("same content must be a noop: %+v %v", pl, err)
	}
	pl = run("ssh.write_file", map[string]any{"path": path, "content": "listen = 9090\n", "mode": "0600"}, provider.Verified)
	if pl.Changes[0].Action != "update" || !strings.Contains(pl.Changes[0].Detail, "mode 0640 -> 0600") {
		t.Fatalf("update plan: %+v", pl.Changes)
	}
	// Roll back to the previous version from the backup.
	pl = run("ssh.restore_backup", map[string]any{"path": path}, provider.Verified)
	first := "listen = 8080\n"
	if pl.Facts["sha256"] != sha(first) {
		t.Fatalf("backup is the previous version: %v", pl.Facts)
	}
	if pl, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "ssh.write_file", Params: map[string]any{"path": path, "content": first, "mode": "0640"}}); err != nil || !pl.Noop {
		t.Fatalf("after restore the file is the first version: %+v %v", pl, err)
	}
	// A failing verify command fails verification.
	run("ssh.run_command", map[string]any{"command": "mkdir -p " + dir, "verify_command": "false"}, provider.VerifyFailed)

	obs, err := p.Discover(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]int{}
	for _, e := range obs.Entities {
		types[e.Type]++
		if e.Type == "host" && (e.Attrs["cpu"].(int) < 1 || e.Attrs["memory_kb"].(int64) == 0 || e.Attrs["os"] == "") {
			t.Fatalf("host facts: %+v", e.Attrs)
		}
	}
	if types["host"] != 1 || types["host.filesystem"] == 0 || types["host.listener"] == 0 {
		t.Fatalf("discovered: %v", types)
	}
}

func sha(s string) string {
	r, _ := (&session{cfg: config{allowed: []string{"/x"}}}).writeParams(provider.ChangeRequest{Params: map[string]any{"path": "/x/y", "content": s}})
	return r.sha
}
