package redis

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveValkey(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	if normalize("maxmemory", "64mb") != "67108864" || normalize("timeout", "5") != "5" {
		t.Fatal("normalize")
	}
	addr := providertest.Env(t, "AETHER_TEST_VALKEY", "scripts/test-targets.sh data")
	h, port, _ := strings.Cut(addr, ":")
	pn, _ := strconv.Atoi(port)
	conn := provider.Connection{ID: "vk", Config: map[string]any{"host": h, "port": pn}, Secret: providertest.Env(t, "AETHER_TEST_VALKEY_PASSWORD", "")}
	ctx := context.Background()
	bad := conn
	bad.Secret = ""
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("no password: %v", err)
	}
	rc, _, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := rc.do("SET", "k"+strconv.Itoa(i), "secret-value", "EX", "3600"); err != nil {
			t.Fatal(err)
		}
	}
	rc.Close()
	providertest.Refused(t, p, conn, "redis.set_config", map[string]any{"setting": "requirepass", "value": "x"})
	providertest.Refused(t, p, conn, "redis.set_config", map[string]any{"setting": "maxmemory-policy", "value": "evict-everything"})
	pl, _ := providertest.Cycle(t, p, conn, "redis.set_config", map[string]any{"setting": "maxmemory", "value": "64mb"}, provider.Verified)
	if pl.Facts["desired"] != "67108864" || pl.Changes[0].Action != "update" {
		t.Fatalf("plan: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "redis.set_config", map[string]any{"setting": "maxmemory-policy", "value": "allkeys-lru"}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "redis.set_config", map[string]any{"setting": "maxmemory", "value": "64mb"}); !pl.Noop {
		t.Fatal("same value is a noop")
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["cache"] != 1 || n["cache.keyspace"] != 1 {
		t.Fatalf("discovered: %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "cache" && (e.Attrs["maxmemory_policy"] != "allkeys-lru" || !strings.HasPrefix(e.Attrs["engine"].(string), "valkey")) {
			t.Fatalf("server: %+v", e.Attrs)
		}
		if e.Type == "cache.keyspace" && e.ObservedState["keys"].(int64) < 20 {
			t.Fatalf("keyspace: %+v", e)
		}
	}
	providertest.Cycle(t, p, conn, "redis.set_config", map[string]any{"setting": "maxmemory", "value": "0"}, provider.Verified)
}
