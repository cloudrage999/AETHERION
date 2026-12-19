package docker

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// run executes a short shell command in a helper container and returns its exit code.
func run(t *testing.T, c *client, image, network string, binds []string, cmd string) int {
	t.Helper()
	ctx := context.Background()
	var created struct {
		ID string `json:"Id"`
	}
	hc := map[string]any{"Binds": binds, "NetworkMode": network}
	if _, err := c.Do(ctx, "POST", "/containers/create", map[string]any{"Image": image, "Cmd": []string{"sh", "-c", cmd}, "HostConfig": hc}, &created); err != nil {
		t.Fatal(err)
	}
	defer c.Do(ctx, "DELETE", "/containers/"+created.ID+"?force=true", nil, nil)
	if _, err := c.Do(ctx, "POST", "/containers/"+created.ID+"/start", nil, nil); err != nil {
		t.Fatal(err)
	}
	var w struct{ StatusCode int }
	if _, err := c.Do(ctx, "POST", "/containers/"+created.ID+"/wait", nil, &w); err != nil {
		t.Fatal(err)
	}
	return w.StatusCode
}

// get follows the IDE's redirect, which sets the session cookie.
func get(url string) (int, string) {
	jar, _ := cookiejar.New(nil)
	res, err := (&http.Client{Jar: jar, Timeout: 10 * time.Second}).Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	return res.StatusCode, string(b)
}

// TestLiveWorkspaces runs OpenVSCode Server workspaces end to end: token access, no egress,
// isolation between workspaces, stop, snapshot, restore and delete.
func TestLiveWorkspaces(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	fwdImage := providertest.Env(t, "AETHER_TEST_WS_FORWARDER_IMAGE", "scripts/test-targets.sh workspaces")
	ideImage := os.Getenv("AETHER_TEST_WS_IMAGE")
	if ideImage == "" {
		ideImage = "gitpod/openvscode-server:1.96.4"
	}
	const helper = "alpine:3.20"
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	p := New()
	ctx := context.Background()
	c, err := newClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	sfx := fmt.Sprint(time.Now().Unix() % 100000)
	a, b := "wsa-"+sfx, "wsb-"+sfx
	token := "tok-0123456789abcdef0123456789"
	req := func(name, action string) provider.WorkspaceRequest {
		return provider.WorkspaceRequest{Action: action, Name: name, IDE: "openvscode", Image: ideImage, Token: token, CPUs: 1, MemoryMB: 1024,
			ForwarderImage: fwdImage, HelperImage: helper}
	}
	do := func(r provider.WorkspaceRequest) *provider.WorkspaceState {
		t.Helper()
		st, err := p.Workspace(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s %s: %v", r.Action, r.Name, err)
		}
		return st
	}
	t.Cleanup(func() {
		if os.Getenv("AETHER_TEST_KEEP") != "" {
			return
		}
		for _, n := range []string{a, b, "wsc-" + sfx} {
			_, _ = p.Workspace(ctx, conn, req(n, provider.WSDelete))
		}
		r := req(a, provider.WSDropSnap)
		r.Snapshot = "snap1"
		_, _ = p.Workspace(ctx, conn, r)
	})

	st := do(req(a, provider.WSEnsure))
	if st.State != "running" || st.HostPort == 0 {
		t.Fatalf("ensure: %+v", st)
	}
	again := do(req(a, provider.WSEnsure))
	if again.HostPort != st.HostPort {
		t.Fatal("ensure is idempotent")
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", st.HostPort)
	var code int
	for i := 0; i < 60; i++ {
		if code, _ = get(base + "/?tkn=" + token); code == 200 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if code != 200 {
		t.Fatalf("IDE with token: %d", code)
	}
	if code, _ := get(base + "/"); code == 200 {
		t.Fatal("the IDE must refuse requests without the token")
	}
	if s := do(req(a, provider.WSStatus)); s.TrafficBytes == 0 {
		t.Fatalf("forwarder traffic: %+v", s)
	}

	// No route out, and no way to reach another workspace.
	n := names(a)
	if run(t, c, helper, n.net, nil, "ip route | grep -q default") == 0 {
		t.Fatal("an internal workspace network must have no default route")
	}
	do(req(b, provider.WSEnsure))
	reach := func(network, target string) bool {
		return run(t, c, helper, network, nil, "wget -q -S -T 3 -O /dev/null http://"+target+":3000/ 2>&1 | grep -q HTTP/") == 0
	}
	if !reach(n.net, n.ws) {
		t.Fatal("the forwarder's network reaches its own workspace")
	}
	if reach(n.net, names(b).ws) {
		t.Fatal("one workspace must not reach another")
	}

	// Write a file, stop, snapshot, restore into a new workspace.
	if run(t, c, helper, "none", []string{n.home + ":/h"}, "echo kept > /h/marker") != 0 {
		t.Fatal("write marker")
	}
	snap := req(a, provider.WSSnapshot)
	snap.Snapshot = "snap1"
	if _, err := p.Workspace(ctx, conn, snap); err == nil {
		t.Fatal("a running workspace is not snapshotted")
	}
	if s := do(req(a, provider.WSStop)); s.State != "stopped" {
		t.Fatalf("stop: %+v", s)
	}
	if s := do(snap); s.Snapshot != n.ws+"-snap-snap1" {
		t.Fatalf("snapshot: %+v", s)
	}
	restore := req("wsc-"+sfx, provider.WSEnsure)
	restore.FromVolume = n.ws + "-snap-snap1"
	do(restore)
	if run(t, c, helper, "none", []string{names("wsc-"+sfx).home + ":/h"}, `test "$(cat /h/marker)" = kept`) != 0 {
		t.Fatal("restored home lacks the marker")
	}
	// Persistence: the home survives a stop and start.
	if s := do(req(a, provider.WSEnsure)); s.State != "running" {
		t.Fatalf("restart: %+v", s)
	}
	if run(t, c, helper, "none", []string{n.home + ":/h"}, `test -f /h/marker`) != 0 {
		t.Fatal("home volume persists")
	}
	if s := do(req(a, provider.WSDelete)); s.State != "absent" {
		t.Fatal("delete")
	}
	if s := do(req(a, provider.WSStatus)); s.State != "absent" || s.HomeVolume != "" {
		t.Fatalf("after delete: %+v", s)
	}
	if !strings.HasPrefix(n.ws, "aeth-ws-") {
		t.Fatal(n)
	}
}

// TestLiveCodeServer runs a code-server workspace: password login, no egress.
func TestLiveCodeServer(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	fwdImage := providertest.Env(t, "AETHER_TEST_WS_FORWARDER_IMAGE", "scripts/test-targets.sh workspaces")
	image := os.Getenv("AETHER_TEST_CODE_SERVER_IMAGE")
	if image == "" {
		t.Skip("AETHER_TEST_CODE_SERVER_IMAGE not set (codercom/code-server:4.96.4)")
	}
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	p := New()
	ctx := context.Background()
	c, _ := newClient(conn)
	name := "wscs-" + fmt.Sprint(time.Now().Unix()%100000)
	token := "pw-0123456789abcdef0123456789"
	req := provider.WorkspaceRequest{Action: provider.WSEnsure, Name: name, IDE: "code-server", Image: image, Token: token, CPUs: 1, MemoryMB: 1024,
		ForwarderImage: fwdImage, HelperImage: "alpine:3.20"}
	t.Cleanup(func() {
		r := req
		r.Action = provider.WSDelete
		_, _ = p.Workspace(ctx, conn, r)
	})
	st, err := p.Workspace(ctx, conn, req)
	if err != nil || st.State != "running" {
		t.Fatalf("ensure: %+v %v", st, err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", st.HostPort)
	noRedirect := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login := func(pw string) *http.Response {
		res, err := noRedirect.PostForm(base+"/login", map[string][]string{"password": {pw}})
		if err != nil {
			return nil
		}
		res.Body.Close()
		return res
	}
	var ok *http.Response
	for i := 0; i < 60; i++ {
		if ok = login(token); ok != nil && ok.StatusCode == 302 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if ok == nil || ok.StatusCode != 302 || len(ok.Cookies()) == 0 {
		t.Fatalf("login with the password: %+v", ok)
	}
	if bad := login("wrong-password"); bad == nil || bad.StatusCode == 302 {
		t.Fatal("a wrong password must not log in")
	}
	if res, err := noRedirect.Get(base + "/"); err != nil || res.StatusCode != 302 || !strings.Contains(res.Header.Get("Location"), "login") {
		t.Fatalf("anonymous request must go to the login page: %v %v", res, err)
	}
	if run(t, c, "alpine:3.20", names(name).net, nil, "ip route | grep -q default") == 0 {
		t.Fatal("no default route")
	}
}

// TestLiveDevContainer runs a workspace in a project image (ubuntu:24.04 as its "ubuntu"
// user) with OpenVSCode Server mounted from its own image, and checks the postCreateCommand,
// the environment, the folder's owner and token-only access.
func TestLiveDevContainer(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	fwdImage := providertest.Env(t, "AETHER_TEST_WS_FORWARDER_IMAGE", "scripts/test-targets.sh workspaces")
	devImage := os.Getenv("AETHER_TEST_DEVCONTAINER_IMAGE")
	if devImage == "" {
		devImage = "ubuntu:24.04"
	}
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	p := New()
	ctx := context.Background()
	c, err := newClient(conn)
	if err != nil {
		t.Fatal(err)
	}
	name := "wsdc-" + fmt.Sprint(time.Now().Unix()%100000)
	token := "tok-0123456789abcdef0123456789"
	r := provider.WorkspaceRequest{Action: provider.WSEnsure, Name: name, IDE: "openvscode", Image: "gitpod/openvscode-server:1.96.4", Token: token, CPUs: 1, MemoryMB: 1024,
		ForwarderImage: fwdImage, HelperImage: "alpine:3.20", DevContainer: &provider.DevContainer{Image: devImage, User: "ubuntu", WorkspaceFolder: "/workspaces/app",
			Env: map[string]string{"GREETING": "hello"}, PostCreate: `echo "$GREETING" > made && id -un >> made`}}
	t.Cleanup(func() {
		if os.Getenv("AETHER_TEST_KEEP") == "" {
			d := r
			d.Action = provider.WSDelete
			_, _ = p.Workspace(ctx, conn, d)
		}
	})
	bad := r
	bad.IDE = "code-server"
	if _, err := p.Workspace(ctx, conn, bad); err == nil || !strings.Contains(err.Error(), "openvscode") {
		t.Fatalf("code-server dev container: %v", err)
	}
	st, err := p.Workspace(ctx, conn, r)
	if err != nil || st.State != "running" || st.HostPort == 0 {
		t.Fatalf("ensure: %+v %v", st, err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", st.HostPort)
	var code int
	for i := 0; i < 60; i++ {
		if code, _ = get(base + "/?tkn=" + token); code == 200 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if code != 200 {
		t.Fatalf("IDE in the dev container: %d", code)
	}
	if code, _ := get(base + "/"); code == 200 {
		t.Fatal("the IDE must refuse requests without the token")
	}
	n := names(name)
	check := `test "$(cat /w/made)" = "$(printf 'hello\nubuntu')" && test -e /w/.aetherion/post-create.done && test "$(stat -c %u /w)" = 1000`
	if rc := run(t, c, "alpine:3.20", "none", []string{n.home + ":/w"}, check); rc != 0 {
		t.Fatalf("post-create output, marker or folder owner wrong (rc %d)", rc)
	}
	in, err := c.inspect(ctx, n.ws)
	if err != nil || in == nil || in.Config.Labels["io.aetherion.workspace"] != name {
		t.Fatalf("inspect: %+v %v", in, err)
	}
}
