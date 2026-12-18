package haproxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	for _, c := range []map[string]any{{"address": "127.0.0.1:9999"}, {"address": "nohost", "allow_unauthenticated": true},
		{"address": "h:1", "allow_unauthenticated": true, "backends": []any{"a b"}}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	c := config{backends: []string{"app"}}
	for _, r := range []provider.ChangeRequest{{Operation: "haproxy.set_server_state", Params: map[string]any{"backend": "other", "server": "s1", "state": "drain"}},
		{Operation: "haproxy.set_server_state", Params: map[string]any{"backend": "app", "server": "s1", "state": "down"}},
		{Operation: "haproxy.set_server_state", Params: map[string]any{"backend": "app", "server": "s1/x", "state": "drain"}},
		{Operation: "haproxy.set_server_weight", Params: map[string]any{"backend": "app", "server": "s1", "weight": 300}},
		{Operation: "haproxy.add_server", Params: map[string]any{"backend": "app", "server": "s3", "address": "host.example:80"}}} {
		if _, err := parseReq(c, r); err == nil {
			t.Errorf("%v accepted", r.Params)
		}
	}
	if _, err := cmd(context.Background(), "127.0.0.1:1", "show info\nshutdown sessions"); err == nil {
		t.Fatal("multi-line command accepted")
	}
}

func TestLiveHAProxy(t *testing.T) {
	addr := providertest.Env(t, "AETHER_TEST_HAPROXY_ADDR", "scripts/test-targets.sh lb")
	front := providertest.Env(t, "AETHER_TEST_HAPROXY_FRONTEND", "scripts/test-targets.sh lb")
	spare := providertest.Env(t, "AETHER_TEST_HAPROXY_SPARE", "scripts/test-targets.sh lb")
	conn := provider.Connection{ID: "lb", Config: map[string]any{"address": addr, "allow_unauthenticated": true, "backends": []any{"app"}}}
	p := New()
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	// hits sends n requests through the frontend and counts the answering servers.
	hits := func(n int) map[string]int {
		out := map[string]int{}
		cl := &http.Client{Timeout: 3 * time.Second}
		for range n {
			resp, err := cl.Get(front)
			if err != nil {
				out["error"]++
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out[strings.TrimSpace(string(b))]++
		}
		return out
	}
	st := func(server, state string) map[string]any {
		return map[string]any{"backend": "app", "server": server, "state": state}
	}
	t.Cleanup(func() {
		for _, s := range []string{"s1", "s2"} {
			_, _ = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "haproxy.set_server_state", Params: st(s, "ready")})
			_, _ = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "haproxy.set_server_weight", Params: map[string]any{"backend": "app", "server": s, "weight": 1}})
		}
		_, _ = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "haproxy.remove_server", Params: map[string]any{"backend": "app", "server": "s3"}})
	})
	if h := hits(4); h["s1"] != 2 || h["s2"] != 2 {
		t.Fatalf("baseline: %v", h)
	}
	// Drain s1: traffic moves to s2 only.
	drain := st("s1", "drain")
	drain["wait_seconds"] = 10
	pl, _ := providertest.Cycle(t, p, conn, "haproxy.set_server_state", drain, provider.Verified)
	if pl.Facts["previous_state"] != "ready" || pl.Changes[0].Detail != "ready -> drain" {
		t.Fatalf("drain plan: %+v", pl)
	}
	if h := hits(4); h["s2"] != 4 {
		t.Fatalf("after drain: %v", h)
	}
	// The last ready server cannot be taken out, by state, weight or removal.
	providertest.Refused(t, p, conn, "haproxy.set_server_state", st("s2", "maint"))
	providertest.Refused(t, p, conn, "haproxy.set_server_weight", map[string]any{"backend": "app", "server": "s2", "weight": 0})
	providertest.Refused(t, p, conn, "haproxy.remove_server", map[string]any{"backend": "app", "server": "s2"})
	// Unless explicitly allowed.
	empty := st("s2", "maint")
	empty["allow_empty_backend"] = true
	if pl := providertest.Plan(t, p, conn, "haproxy.set_server_state", empty); len(pl.Warnings) == 0 {
		t.Fatal("empty backend without a warning")
	}
	providertest.Cycle(t, p, conn, "haproxy.set_server_state", st("s1", "maint"), provider.Verified)
	providertest.Cycle(t, p, conn, "haproxy.set_server_state", st("s1", "ready"), provider.Verified)
	if pl := providertest.Plan(t, p, conn, "haproxy.set_server_state", st("s1", "ready")); !pl.Noop {
		t.Fatal("ready again is not a no-op")
	}
	// Weights: 3 to 1.
	providertest.Cycle(t, p, conn, "haproxy.set_server_weight", map[string]any{"backend": "app", "server": "s1", "weight": 3}, provider.Verified)
	if h := hits(8); h["s1"] != 6 || h["s2"] != 2 {
		t.Fatalf("weighted: %v", h)
	}
	// Add a server: it takes traffic; remove it again.
	add := map[string]any{"backend": "app", "server": "s3", "address": spare, "weight": 1}
	providertest.Cycle(t, p, conn, "haproxy.add_server", add, provider.Verified)
	if h := hits(10); h["s3"] == 0 {
		t.Fatalf("added server got no traffic: %v", h)
	}
	providertest.Refused(t, p, conn, "haproxy.add_server", map[string]any{"backend": "app", "server": "s3", "address": "10.9.9.9:80"})
	providertest.Cycle(t, p, conn, "haproxy.remove_server", map[string]any{"backend": "app", "server": "s3"}, provider.Verified)
	if h := hits(5); h["s3"] != 0 || h["error"] != 0 {
		t.Fatalf("after removal: %v", h)
	}
	providertest.Refused(t, p, conn, "haproxy.set_server_state", map[string]any{"backend": "nope", "server": "s1", "state": "drain"})
	_, n := providertest.Discover(t, p, conn)
	if n["haproxy.frontend"] != 1 || n["haproxy.backend"] < 1 || n["haproxy.server"] != 2 {
		t.Fatalf("discovered %v", n)
	}
}
