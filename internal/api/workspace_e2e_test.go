package api_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestWorkspaces runs OpenVSCode Server workspaces through the API on a live Docker host:
// policy and quotas, owner-only access, idle stop, TTL, snapshot and restore, and that the
// access token never appears in a job (CAP-DEV-002..007, CAP-DEV-010).
func TestWorkspaces(t *testing.T) {
	host := os.Getenv("AETHER_TEST_DOCKER_HOST")
	fwd := os.Getenv("AETHER_TEST_WS_FORWARDER_IMAGE")
	if host == "" || fwd == "" {
		t.Skip("AETHER_TEST_DOCKER_HOST and AETHER_TEST_WS_FORWARDER_IMAGE not set (scripts/test-targets.sh workspaces)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev1@example.test", "display_name": "Dev One", "role": "developer", "password": "developer-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev2@example.test", "display_name": "Dev Two", "role": "developer", "password": "developer-long-password"}, 201)
	dev := e.login("dev1@example.test", "developer-long-password")
	other := e.login("dev2@example.test", "developer-long-password")

	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "box"}, 409) // not configured
	dockerConn := e.do("POST", o+"/connections", tok, map[string]any{"name": "ws-host", "provider": "docker", "config": map[string]any{"host": host, "allow_local_socket": true}}, 201)["connection"].(map[string]any)["id"].(string)
	settings := map[string]any{"connection_id": dockerConn, "forwarder_image": fwd, "max_per_user": 1, "max_cpus": 2, "max_memory_mb": 2048,
		"default_ttl_hours": 8, "max_ttl_hours": 24, "idle_stop_minutes": 30}
	e.do("PUT", o+"/workspaces/settings", dev, settings, 403)
	e.do("PUT", o+"/workspaces/settings", tok, settings, 200)

	wait := func(id, as string, cond func(map[string]any) bool) map[string]any {
		t.Helper()
		var ws map[string]any
		e.drive(func() bool {
			ws = e.do("GET", o+"/workspaces/"+id, as, nil, 200)["workspace"].(map[string]any)
			return cond(ws)
		})
		return ws
	}
	settled := func(ws map[string]any) bool { return ws["pending_action"] == nil }

	// Quotas apply before anything runs.
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "big", "cpus": 4}, 403)
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "open", "allow_egress": true}, 403)
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "long", "ttl_hours": 100}, 403)
	// Created with exactly the body the console's Workspaces page sends (web/src/pages/Workspaces.tsx):
	// its form starts from the organization's limits and default lifetime.
	st := e.do("GET", o+"/workspaces/settings", dev, nil, 200)["settings"].(map[string]any)
	page := map[string]any{"name": "box", "ide": "openvscode", "cpus": min(2, st["max_cpus"].(float64)), "memory_mb": min(4096, st["max_memory_mb"].(float64)),
		"ttl_hours": st["default_ttl_hours"], "allow_egress": false}
	id := e.do("POST", o+"/workspaces", dev, page, 202)["workspace"].(map[string]any)["id"].(string)
	t.Cleanup(func() {
		// Leave nothing on the Docker host, whatever state the test stopped in.
		for _, w := range e.do("GET", o+"/workspaces?all=true", tok, nil, 200)["items"].([]any) {
			e.do("DELETE", o+"/workspaces/"+w.(map[string]any)["id"].(string), tok, nil, 0)
		}
		e.drive(func() bool {
			var n int
			_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
				return tx.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind='workspace.op' AND status IN ('queued','leased')`).Scan(&n)
			})
			return n == 0
		})
	})
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "box2", "cpus": 1, "memory_mb": 1024}, 403) // one per user
	ws := wait(id, dev, settled)
	if ws["status"] != "running" || ws["host_port"] == nil {
		t.Fatalf("workspace: %v", ws)
	}

	// Only the owner gets the token; admins see the workspace but cannot open it.
	e.do("GET", o+"/workspaces/"+id+"/access", tok, nil, 403)
	e.do("GET", o+"/workspaces/"+id, other, nil, 404)
	e.do("GET", o+"/workspaces?all=true", dev, nil, 403)
	if n := len(e.do("GET", o+"/workspaces?all=true", tok, nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("admin list: %d", n)
	}
	acc := e.do("GET", o+"/workspaces/"+id+"/access", dev, nil, 200)["access"].(map[string]any)
	url, token := acc["url"].(string), acc["token"].(string)
	if !strings.Contains(url, "tkn="+token) || len(token) < 32 {
		t.Fatalf("access: %v", acc)
	}
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	code := 0
	for i := 0; i < 60 && code != 200; i++ {
		if res, err := cl.Get(url); err == nil {
			code = res.StatusCode
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		if code != 200 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if code != 200 {
		t.Fatalf("IDE: %d", code)
	}
	// The token is never stored in a job's input or result.
	var leaked int
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE input::text LIKE '%'||$1||'%' OR coalesce(result::text,'') LIKE '%'||$1||'%'`, token).Scan(&leaked)
	}); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("token found in %d jobs", leaked)
	}
	audit := e.do("GET", o+"/audit?action=workspace.accessed", tok, nil, 200)["items"].([]any)
	if len(audit) != 1 {
		t.Fatalf("access audit: %d", len(audit))
	}

	backdate := func(col string) {
		t.Helper()
		if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(e.ctx, `UPDATE workspaces SET `+col+` = now() - interval '2 hours' WHERE id=$1`, id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func() {
		e.do("POST", o+"/workspaces/sweep", tok, nil, 200)
		e.drive(func() bool {
			var n int
			_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
				return tx.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind='workspace.op' AND status IN ('queued','leased')`).Scan(&n)
			})
			return n == 0
		})
	}
	// Idle stop: the first check sees new traffic and records activity; after an idle hour with
	// no new traffic the next check stops it.
	backdate("last_activity_at")
	sweep()
	ws = e.do("GET", o+"/workspaces/"+id, dev, nil, 200)["workspace"].(map[string]any)
	if ws["status"] != "running" {
		t.Fatalf("traffic since the last check counts as activity: %v", ws)
	}
	backdate("last_activity_at")
	sweep()
	ws = wait(id, dev, settled)
	if ws["status"] != "stopped" || ws["stop_reason"] != "idle" {
		t.Fatalf("idle stop: %v", ws)
	}

	// TTL: an expired workspace is stopped and cannot start until extended.
	e.do("POST", o+"/workspaces/"+id+"/start", dev, nil, 202)
	wait(id, dev, settled)
	backdate("expires_at")
	sweep()
	ws = wait(id, dev, settled)
	if ws["status"] != "stopped" || ws["stop_reason"] != "ttl" {
		t.Fatalf("ttl stop: %v", ws)
	}
	e.do("POST", o+"/workspaces/"+id+"/start", dev, nil, 409)
	e.do("POST", o+"/workspaces/"+id+"/extend", dev, map[string]any{"hours": 48}, 403)
	e.do("POST", o+"/workspaces/"+id+"/extend", dev, map[string]any{"hours": 4}, 200)

	// Snapshot the stopped workspace, delete it, restore the snapshot into a new one.
	snap := e.do("POST", o+"/workspaces/"+id+"/snapshots", dev, map[string]any{"name": "before-upgrade"}, 202)["snapshot"].(map[string]any)["id"].(string)
	ws = wait(id, dev, settled)
	if len(ws["snapshots"].([]any)) != 1 || ws["snapshots"].([]any)[0].(map[string]any)["status"] != "ready" {
		t.Fatalf("snapshot: %v", ws["snapshots"])
	}
	e.do("DELETE", o+"/workspaces/"+id, dev, nil, 202)
	ws = wait(id, dev, settled)
	if ws["status"] != "deleted" {
		t.Fatalf("delete: %v", ws)
	}
	e.do("POST", o+"/workspaces", other, map[string]any{"name": "steal", "cpus": 1, "memory_mb": 1024, "from_snapshot": snap}, 403)
	id = e.do("POST", o+"/workspaces", dev, map[string]any{"name": "box", "cpus": 1, "memory_mb": 1024, "from_snapshot": snap}, 202)["workspace"].(map[string]any)["id"].(string)
	if ws := wait(id, dev, settled); ws["status"] != "running" {
		t.Fatalf("restore: %v", ws)
	}
	e.do("DELETE", o+"/workspaces/snapshots/"+snap, other, nil, 403)
	e.do("DELETE", o+"/workspaces/snapshots/"+snap, dev, nil, 202)
	e.do("DELETE", o+"/workspaces/"+id, dev, nil, 202)
	if ws := wait(id, dev, settled); ws["status"] != "deleted" {
		t.Fatalf("delete restored: %v", ws)
	}
}
