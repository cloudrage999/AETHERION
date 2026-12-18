package docker

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestNetworkParams(t *testing.T) {
	for _, bad := range []map[string]any{{"network": "host"}, {"network": "a/b"}, {"network": "n", "subnet": "10.1.2.3/24"},
		{"network": "n", "subnet": "10.1.2.0/24", "gateway": "10.9.9.1"}, {"network": "n", "gateway": "10.1.2.1"}, {"network": "n", "subnet": "10.1.2.0/32"}} {
		if _, err := parseNet(provider.ChangeRequest{Params: bad}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// TestLiveNetworks segments real containers: two internal networks cannot reach each other
// until a container is attached to both, and have no route out of the host.
func TestLiveNetworks(t *testing.T) {
	p := New()
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	image := os.Getenv("AETHER_TEST_DOCKER_IMAGE")
	if image == "" {
		image = "alpine:3.20"
	}
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	sfx := fmt.Sprintf("%d", time.Now().UnixNano()%1e6)
	netA, netB, vol := "aeth-seg-a-"+sfx, "aeth-seg-b-"+sfx, "aeth-seg-vol-"+sfx
	x, y := "aeth-seg-x-"+sfx, "aeth-seg-y-"+sfx
	dk := func(args ...string) (string, error) {
		out, err := exec.Command("docker", args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	t.Cleanup(func() {
		_, _ = dk("rm", "-f", x, y)
		_, _ = dk("network", "rm", netA, netB, "aeth-seg-raw-"+sfx)
		_, _ = dk("volume", "rm", vol)
	})
	sub := func(n int) string { return fmt.Sprintf("10.%d.%d.0/24", 200+int(time.Now().Unix()%50), n) }
	a, b := sub(1), sub(2)
	pl, _ := providertest.Cycle(t, p, conn, "docker.create_network", map[string]any{"network": netA, "subnet": a, "internal": true}, provider.Verified)
	if pl.Changes[0].Action != "create" || !strings.Contains(pl.Changes[0].Detail, "internal") {
		t.Fatalf("plan: %+v", pl.Changes)
	}
	providertest.Cycle(t, p, conn, "docker.create_network", map[string]any{"network": netB, "subnet": b, "internal": true}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "docker.create_network", map[string]any{"network": netA, "subnet": a, "internal": true}); !pl.Noop {
		t.Fatal("existing network not a no-op")
	}
	// Overlapping subnets and changing an existing network are refused.
	providertest.Refused(t, p, conn, "docker.create_network", map[string]any{"network": "aeth-seg-c-" + sfx, "subnet": strings.Replace(a, ".0/24", ".128/25", 1)})
	providertest.Refused(t, p, conn, "docker.create_network", map[string]any{"network": netA, "subnet": a, "internal": false})

	providertest.Cycle(t, p, conn, "docker.create_volume", map[string]any{"volume": vol}, provider.Verified)
	run := func(name, network string, cmd []string, vols map[string]any) {
		params := map[string]any{"container": name, "image": image, "cmd": cmd, "memory_mb": 32, "cpus": 0.1, "network": network, "restart": "no"}
		if vols != nil {
			params["volumes"] = vols
		}
		providertest.Cycle(t, p, conn, "docker.run_container", params, provider.Verified)
	}
	run(x, netA, []string{"sleep", "600"}, map[string]any{vol: "/data"})
	run(y, netB, []string{"sh", "-c", "while true; do nc -l -p 8080 </dev/null; done"}, nil)
	yip, err := dk("inspect", "-f", "{{(index .NetworkSettings.Networks \""+netB+"\").IPAddress}}", y)
	if err != nil || yip == "" {
		t.Fatalf("y address: %s %v", yip, err)
	}
	reach := func() bool {
		_, err := dk("exec", x, "nc", "-z", "-w", "2", yip, "8080")
		return err == nil
	}
	if reach() {
		t.Fatal("containers on separate networks reached each other")
	}
	if out, _ := dk("exec", x, "ip", "route"); strings.Contains(out, "default") {
		t.Fatalf("internal network has a default route: %s", out)
	}
	pl, _ = providertest.Cycle(t, p, conn, "docker.connect_container", map[string]any{"container": x, "network": netB}, provider.Verified)
	if !strings.Contains(pl.Changes[0].Detail, "it can then reach "+y) {
		t.Fatalf("connect plan: %+v", pl.Changes)
	}
	if !reach() {
		t.Fatal("attached container cannot reach its new peer")
	}
	// Networks with containers and volumes in use are not removed.
	providertest.Refused(t, p, conn, "docker.remove_network", map[string]any{"network": netB})
	providertest.Refused(t, p, conn, "docker.remove_volume", map[string]any{"volume": vol})
	providertest.Cycle(t, p, conn, "docker.disconnect_container", map[string]any{"container": x, "network": netB}, provider.Verified)
	if reach() {
		t.Fatal("detached container still reaches the other network")
	}
	providertest.Refused(t, p, conn, "docker.disconnect_container", map[string]any{"container": x, "network": netA})
	// Objects AETHERION did not create are left alone.
	if _, err := dk("network", "create", "aeth-seg-raw-"+sfx); err != nil {
		t.Fatal(err)
	}
	providertest.Refused(t, p, conn, "docker.remove_network", map[string]any{"network": "aeth-seg-raw-" + sfx})

	obs, n := providertest.Discover(t, p, conn)
	if n["docker.network"] < 3 || n["docker.volume"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "docker.network" && e.Name == netA && (e.Attrs["internal"] != true || fmt.Sprint(e.Attrs["subnets"]) != "["+a+"]") {
			t.Fatalf("network attrs: %v", e.Attrs)
		}
		if e.Type == "docker.volume" && e.Name == vol && fmt.Sprint(e.ObservedState["used_by"]) != "["+x+"]" {
			t.Fatalf("volume state: %v", e.ObservedState)
		}
	}
	for _, c := range []string{x, y} {
		providertest.Cycle(t, p, conn, "docker.remove_container", map[string]any{"container": c, "force": true}, provider.Verified)
	}
	pl, _ = providertest.Cycle(t, p, conn, "docker.remove_volume", map[string]any{"volume": vol}, provider.Verified)
	if len(pl.Warnings) == 0 {
		t.Fatal("volume removal without a data-loss warning")
	}
	for _, nw := range []string{netA, netB} {
		providertest.Cycle(t, p, conn, "docker.remove_network", map[string]any{"network": nw}, provider.Verified)
	}
}
