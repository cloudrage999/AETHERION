package meshcentral

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	bad := []provider.ChangeRequest{
		{Operation: "meshcentral.create_device_group", Params: map[string]any{"name": "a", "kind": "amt"}},
		{Operation: "meshcentral.create_device_group", Params: map[string]any{"name": "<b>", "kind": "agent"}},
		{Operation: "meshcentral.add_local_device", Params: map[string]any{"group": "g", "name": "d", "host": "a b", "os": "linux"}},
		{Operation: "meshcentral.add_local_device", Params: map[string]any{"group": "g", "name": "d", "host": "10.0.0.1", "os": "bsd"}},
		{Operation: "meshcentral.remove_local_device", Params: map[string]any{"name": "d"}},
	}
	for _, r := range bad {
		if _, err := parse(r); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
	if _, err := parseConfig(map[string]any{"url": "http://mesh", "user": "u"}); err == nil {
		t.Fatal("http accepted")
	}
	if _, err := parseConfig(map[string]any{"url": "https://mesh", "user": "u", "insecure_skip_tls_verify": true}); err == nil {
		t.Fatal("skip verify accepted")
	}
}

// TestLiveMeshCentral runs against MeshCentral 1.3.3 over its control WebSocket with the
// server's own root certificate: wrong password and untrusted certificate refused, an agent
// group and a local group created, an agentless device added and discovered, refusal to put
// a local device in an agent group and to delete a group that holds a device, then removal
// of the device and both groups.
func TestLiveMeshCentral(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_MESHCENTRAL", "scripts/test-targets.sh meshcentral")
	ca, err := os.ReadFile(os.Getenv("AETHER_TEST_MESHCENTRAL_CA"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"url": base, "user": os.Getenv("AETHER_TEST_MESHCENTRAL_USER"), "ca_cert": string(ca), "tls_server_name": os.Getenv("AETHER_TEST_MESHCENTRAL_NAME")}
	conn := provider.Connection{ID: "mesh", Secret: os.Getenv("AETHER_TEST_MESHCENTRAL_PASSWORD"), Config: cfg}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if err := p.Health(ctx, provider.Connection{ID: "x", Secret: "wrong", Config: cfg}); err == nil {
		t.Fatal("wrong password is healthy")
	}
	untrusted := map[string]any{"url": base, "user": cfg["user"], "tls_server_name": cfg["tls_server_name"]}
	if err := p.Health(ctx, provider.Connection{ID: "x", Secret: conn.Secret, Config: untrusted}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	agents, local := "aeth-agents-"+sfx, "aeth-local-"+sfx
	t.Cleanup(func() {
		for _, r := range []provider.ChangeRequest{
			{Operation: "meshcentral.remove_local_device", Params: map[string]any{"group": local, "name": "pdu-1"}},
			{Operation: "meshcentral.delete_device_group", Params: map[string]any{"name": local}},
			{Operation: "meshcentral.delete_device_group", Params: map[string]any{"name": agents}},
		} {
			p.Apply(context.Background(), conn, r)
		}
	})
	providertest.Refused(t, p, conn, "meshcentral.add_local_device", map[string]any{"group": local, "name": "pdu-1", "host": "10.20.0.5", "os": "linux"}) // no group yet
	providertest.Cycle(t, p, conn, "meshcentral.create_device_group", map[string]any{"name": agents, "kind": "agent", "description": "servers"}, provider.Verified)
	providertest.Cycle(t, p, conn, "meshcentral.create_device_group", map[string]any{"name": local, "kind": "local"}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "meshcentral.create_device_group", map[string]any{"name": local, "kind": "local"}); !pl.Noop {
		t.Fatal("existing group is not a noop")
	}
	providertest.Refused(t, p, conn, "meshcentral.create_device_group", map[string]any{"name": local, "kind": "agent"})
	providertest.Refused(t, p, conn, "meshcentral.add_local_device", map[string]any{"group": agents, "name": "pdu-1", "host": "10.20.0.5", "os": "linux"})
	providertest.Cycle(t, p, conn, "meshcentral.add_local_device", map[string]any{"group": local, "name": "pdu-1", "host": "10.20.0.5", "os": "linux"}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "meshcentral.add_local_device", map[string]any{"group": local, "name": "pdu-1", "host": "10.20.0.5", "os": "linux"}); !pl.Noop {
		t.Fatal("existing device is not a noop")
	}
	providertest.Refused(t, p, conn, "meshcentral.add_local_device", map[string]any{"group": local, "name": "pdu-1", "host": "10.20.0.6", "os": "linux"})
	providertest.Refused(t, p, conn, "meshcentral.delete_device_group", map[string]any{"name": local})

	obs, n := providertest.Discover(t, p, conn)
	if n["meshcentral.server"] != 1 || n["meshcentral.device_group"] < 2 || n["meshcentral.device"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	found := false
	for _, e := range obs.Entities {
		if e.Type == "meshcentral.device" && e.Name == "pdu-1" && e.Attrs["host"] == "10.20.0.5" && e.Attrs["os"] == "linux" {
			found = true
		}
		if e.Type == "meshcentral.device_group" && e.Name == local && (e.Attrs["kind"] != "local" || e.ObservedState["devices"] != 1 || e.Attrs["administered"] != true) {
			t.Fatalf("group: %+v", e)
		}
	}
	if !found {
		t.Fatalf("device not discovered: %+v", obs.Entities)
	}
	only := map[string]any{"url": base, "user": cfg["user"], "ca_cert": cfg["ca_cert"], "tls_server_name": cfg["tls_server_name"], "groups": []any{agents, "missing"}}
	o2, n2 := providertest.Discover(t, p, provider.Connection{ID: "mesh", Secret: conn.Secret, Config: only})
	if n2["meshcentral.device_group"] != 1 || n2["meshcentral.device"] != 0 || len(o2.Warnings) != 1 {
		t.Fatalf("limited discovery %v %v", n2, o2.Warnings)
	}

	pl, _ := providertest.Cycle(t, p, conn, "meshcentral.remove_local_device", map[string]any{"group": local, "name": "pdu-1"}, provider.Verified)
	if prev := pl.Facts["previous"].(map[string]any); prev["host"] != "10.20.0.5" {
		t.Fatalf("plan %+v", pl.Facts)
	}
	providertest.Cycle(t, p, conn, "meshcentral.delete_device_group", map[string]any{"name": local}, provider.Verified)
	providertest.Cycle(t, p, conn, "meshcentral.delete_device_group", map[string]any{"name": agents}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "meshcentral.delete_device_group", map[string]any{"name": agents}); !pl.Noop {
		t.Fatal("deleted group is not a noop")
	}
}
