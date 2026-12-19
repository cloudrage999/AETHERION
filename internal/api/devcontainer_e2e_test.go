package api_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestDevContainerWorkspaces creates a workspace from a devcontainer.json (with comments
// and trailing commas) on a live Docker host: the organization allowlist, refused keys,
// ignored keys, and the IDE served from inside the project image (CAP-DEV-003).
func TestDevContainerWorkspaces(t *testing.T) {
	host := os.Getenv("AETHER_TEST_DOCKER_HOST")
	fwd := os.Getenv("AETHER_TEST_WS_FORWARDER_IMAGE")
	if host == "" || fwd == "" {
		t.Skip("AETHER_TEST_DOCKER_HOST and AETHER_TEST_WS_FORWARDER_IMAGE not set (scripts/test-targets.sh workspaces)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev1@example.test", "display_name": "Dev One", "role": "developer", "password": "developer-long-password"}, 201)
	dev := e.login("dev1@example.test", "developer-long-password")
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "ws-host", "provider": "docker", "config": map[string]any{"host": host, "allow_local_socket": true}}, 201)["connection"].(map[string]any)["id"].(string)
	settings := map[string]any{"connection_id": conn, "forwarder_image": fwd, "max_per_user": 2, "max_cpus": 2, "max_memory_mb": 2048,
		"default_ttl_hours": 8, "max_ttl_hours": 24, "idle_stop_minutes": 30}
	e.do("PUT", o+"/workspaces/settings", tok, settings, 200)
	t.Cleanup(func() {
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
	dc := `{
  // Project dev container
  "name": "app",
  "image": "ubuntu:24.04",
  "remoteUser": "ubuntu",
  "workspaceFolder": "/workspaces/app",
  "containerEnv": {"GREETING": "hello"},
  "postCreateCommand": ["sh", "-c", "echo $GREETING > made"],
  /* editor settings have no effect here */
  "customizations": {"vscode": {"extensions": ["golang.go"]}},
}`
	create := func(body map[string]any, want int) map[string]any {
		t.Helper()
		return e.do("POST", o+"/workspaces", dev, body, want)
	}
	create(map[string]any{"name": "dc", "devcontainer": dc}, 403) // not enabled
	settings["devcontainer_images"] = []string{"ubuntu:"}
	e.do("PUT", o+"/workspaces/settings", tok, settings, 200)
	create(map[string]any{"name": "dc", "devcontainer": map[string]any{"image": "alpine:3.20"}}, 403)
	create(map[string]any{"name": "dc", "devcontainer": map[string]any{"image": "ubuntu:24.04", "features": map[string]any{"ghcr.io/devcontainers/features/go:1": map[string]any{}}}}, 400)
	create(map[string]any{"name": "dc", "devcontainer": map[string]any{"build": map[string]any{"dockerfile": "Dockerfile"}}}, 400)
	create(map[string]any{"name": "dc", "devcontainer": map[string]any{"image": "ubuntu:24.04", "privileged": true}}, 400)
	create(map[string]any{"name": "dc", "devcontainer": map[string]any{"image": "ubuntu:24.04", "workspaceFolder": "/workspaces/${localWorkspaceFolderBasename}"}}, 400)
	create(map[string]any{"name": "dc", "ide": "code-server", "devcontainer": map[string]any{"image": "ubuntu:24.04"}}, 400)

	w := create(map[string]any{"name": "dc", "cpus": 1, "memory_mb": 1024, "devcontainer": dc}, 202)["workspace"].(map[string]any)
	if ig, _ := w["devcontainer_ignored"].([]any); len(ig) != 1 || ig[0] != "customizations" {
		t.Fatalf("ignored: %v", w["devcontainer_ignored"])
	}
	m := func(v any) map[string]any { r, _ := v.(map[string]any); return r }
	cfg := m(w["devcontainer"])
	if cfg["image"] != "ubuntu:24.04" || cfg["user"] != "ubuntu" || cfg["post_create"] != `'sh' '-c' 'echo $GREETING > made'` || m(cfg["env"])["GREETING"] != "hello" {
		t.Fatalf("config: %v", cfg)
	}
	id := w["id"].(string)
	var ws map[string]any
	e.driveFor(2*time.Minute, func() bool {
		ws = e.do("GET", o+"/workspaces/"+id, dev, nil, 200)["workspace"].(map[string]any)
		return ws["pending_action"] == nil
	})
	if ws["status"] != "running" || ws["host_port"] == nil {
		t.Fatalf("workspace: %v", ws)
	}
	acc := e.do("GET", o+"/workspaces/"+id+"/access", dev, nil, 200)["access"].(map[string]any)
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	code := 0
	for i := 0; i < 60 && code != 200; i++ {
		if res, err := cl.Get(acc["url"].(string)); err == nil {
			code = res.StatusCode
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		if code != 200 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if code != 200 {
		t.Fatalf("IDE in the dev container: %d", code)
	}
	// The job carries the configuration but not the token.
	var n int
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind='workspace.op' AND input->'request'->'devcontainer'->>'image'='ubuntu:24.04' AND input::text NOT LIKE '%'||$1||'%'`, acc["token"]).Scan(&n)
	}); err != nil || n == 0 {
		t.Fatalf("job input: %d %v", n, err)
	}
}
