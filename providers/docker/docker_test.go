package docker

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	if err := p.ValidateConfig(map[string]any{"host": "unix:///var/run/docker.sock"}); err == nil {
		t.Fatal("the local socket needs an explicit acknowledgement")
	}
	if err := p.ValidateConfig(map[string]any{"host": "http://docker:2375"}); err == nil {
		t.Fatal("plain http is refused")
	}
	for _, bad := range []map[string]any{
		{"container": "c", "image": "alpine:3.20", "memory_mb": 64, "cpus": 0.5, "network": "host"},
		{"container": "c", "image": "alpine:3.20", "memory_mb": 64, "cpus": 0.5, "volumes": map[string]any{"/etc": "/host-etc"}},
		{"container": "c", "image": "alpine:3.20", "cpus": 0.5},
		{"container": "c", "image": "alpine:3.20", "memory_mb": 64, "cpus": 0.5, "env": map[string]any{"BAD-NAME": "x"}},
	} {
		if _, err := parseRun(provider.ChangeRequest{Operation: "docker.run_container", Params: bad}); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestLiveDocker(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	image := os.Getenv("AETHER_TEST_DOCKER_IMAGE")
	if image == "" {
		image = "alpine:3.20"
	}
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("aeth-test-%d", time.Now().UnixNano()%1e6)
	vol := name + "-data"
	params := map[string]any{"container": name, "image": image, "cmd": []string{"sleep", "300"}, "memory_mb": 64, "cpus": 0.25,
		"env": map[string]any{"APP_MODE": "test"}, "volumes": map[string]any{vol: "/data"}, "network": "none", "restart": "no"}
	pl, _ := providertest.Cycle(t, p, conn, "docker.run_container", params, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "docker.run_container", params); !pl.Noop {
		t.Fatal("a running container is a noop")
	}
	other := map[string]any{"container": name, "image": "registry:2", "memory_mb": 64, "cpus": 0.25}
	providertest.Refused(t, p, conn, "docker.run_container", other)
	obs, n := providertest.Discover(t, p, conn)
	if n["docker.engine"] != 1 || n["docker.container"] < 1 || n["docker.image"] < 1 || n["docker.volume"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var mounts bool
	for _, r := range obs.Relationships {
		mounts = mounts || (r.Type == "mounts" && r.DstRef == obs.Entities[0].ProviderRef+"/volume/"+vol)
	}
	if !mounts {
		t.Fatal("container -> volume relationship missing")
	}
	providertest.Refused(t, p, conn, "docker.remove_container", map[string]any{"container": name})
	providertest.Cycle(t, p, conn, "docker.restart_container", map[string]any{"container": name}, provider.Verified)
	providertest.Cycle(t, p, conn, "docker.stop_container", map[string]any{"container": name, "timeout_seconds": 1}, provider.Verified)
	providertest.Cycle(t, p, conn, "docker.start_container", map[string]any{"container": name}, provider.Verified)
	providertest.Cycle(t, p, conn, "docker.remove_container", map[string]any{"container": name, "force": true}, provider.Verified)
	// Containers AETHERION did not create are never removed.
	for _, e := range obs.Entities {
		if e.Type == "docker.container" && e.Attrs["managed"] == false && !strings.HasPrefix(e.Name, "aeth-chaos-") { // those come and go with another test
			providertest.Refused(t, p, conn, "docker.remove_container", map[string]any{"container": e.Name, "force": true})
			break
		}
	}
	c, _ := newClient(conn)
	_, _ = c.Do(ctx, "DELETE", "/volumes/"+vol, nil, nil)
}
