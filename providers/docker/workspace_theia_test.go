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

// TestLiveTheiaWorkspace runs an Eclipse Theia workspace (CAP-INT-088). Theia has no login, so
// the forwarder's token gate guards it: anonymous and wrong-token requests are refused, the
// token link opens the IDE, and the workspace network has no route out.
func TestLiveTheiaWorkspace(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	fwdImage := providertest.Env(t, "AETHER_TEST_WS_FORWARDER_IMAGE", "scripts/test-targets.sh workspaces")
	image := os.Getenv("AETHER_TEST_THEIA_IMAGE")
	if image == "" {
		t.Skip("AETHER_TEST_THEIA_IMAGE not set (theiacloud/theia-cloud-demo:latest)")
	}
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	p := New()
	ctx := context.Background()
	c, _ := newClient(conn)
	name := "wsth-" + fmt.Sprint(time.Now().Unix()%100000)
	token := "tok-0123456789abcdef0123456789"
	req := provider.WorkspaceRequest{Action: provider.WSEnsure, Name: name, IDE: "theia", Image: image, Token: token, CPUs: 1, MemoryMB: 1536,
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
	get := func(cl *http.Client, u string) (int, string) {
		res, err := cl.Get(u)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		return res.StatusCode, string(b)
	}
	plain := &http.Client{Timeout: 10 * time.Second}
	code, _ := get(plain, base+"/")
	for i := 0; i < 40 && code == 0; i++ {
		time.Sleep(250 * time.Millisecond)
		code, _ = get(plain, base+"/")
	}
	if code != 401 {
		t.Fatalf("anonymous: %d", code)
	}
	if code, _ := get(plain, base+"/?tkn=wrong-token-0123456789abcdef"); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	var body string
	for i := 0; i < 120; i++ {
		if code, body = get(cl, base+"/?tkn="+token); code == 200 && strings.Contains(strings.ToLower(body), "theia") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if code != 200 || !strings.Contains(strings.ToLower(body), "theia") {
		t.Fatalf("theia through the gate: %d %.300s", code, body)
	}
	if run(t, c, "alpine:3.20", names(name).net, nil, "ip route | grep -q default") == 0 {
		t.Fatal("no-egress workspace network has a default route")
	}
}
