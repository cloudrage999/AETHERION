package pulsar

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLivePulsar(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_PULSAR", "scripts/test-targets.sh delivery")
	conn := provider.Connection{ID: "pl", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 60 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	ns := fmt.Sprintf("orders-%d", time.Now().UnixNano()%1e6)
	nsp := map[string]any{"tenant": "public", "namespace": ns}
	providertest.Refused(t, p, conn, "pulsar.create_namespace", map[string]any{"tenant": "pulsar", "namespace": "x"})
	providertest.Cycle(t, p, conn, "pulsar.create_namespace", nsp, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "pulsar.create_namespace", nsp); !pl.Noop {
		t.Fatal("existing namespace must be a noop")
	}

	tp := map[string]any{"tenant": "public", "namespace": ns, "topic": "created", "partitions": 3}
	providertest.Cycle(t, p, conn, "pulsar.create_topic", tp, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "pulsar.create_topic", tp); !pl.Noop {
		t.Fatal("same partitions must be a noop")
	}
	providertest.Refused(t, p, conn, "pulsar.create_topic", map[string]any{"tenant": "public", "namespace": ns, "topic": "created", "partitions": 5})

	ret := map[string]any{"tenant": "public", "namespace": ns, "minutes": 60, "size_mb": 100}
	pl := providertest.Plan(t, p, conn, "pulsar.set_retention", ret)
	if len(pl.Warnings) != 0 {
		t.Fatalf("growing retention from none should not warn: %v", pl.Warnings)
	}
	providertest.Cycle(t, p, conn, "pulsar.set_retention", ret, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "pulsar.set_retention", map[string]any{"tenant": "public", "namespace": ns, "minutes": 10, "size_mb": 100}); len(pl.Warnings) == 0 {
		t.Fatal("shrinking retention must warn")
	}

	// A subscription with unacknowledged messages blocks deletion.
	c, _ := client(conn)
	if _, err := c.Do(ctx, "PUT", "/admin/v2/persistent/public/"+ns+"/created/subscription/billing", []byte{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(ctx, "POST", "/topics/persistent/public/"+ns+"/created", map[string]any{"messages": []map[string]any{{"payload": "order-1"}, {"payload": "order-2"}}}, nil); err != nil {
		t.Fatal(err)
	}
	var obs *provider.Observation
	for i := 0; i < 20; i++ {
		var n map[string]int
		obs, n = providertest.Discover(t, p, conn)
		if n["pulsar.instance"] != 1 || n["pulsar.tenant"] < 2 || n["pulsar.topic"] < 1 {
			t.Fatalf("discovered %v", n)
		}
		if found(obs, ns) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !found(obs, ns) {
		t.Fatal("backlog not discovered")
	}
	del := map[string]any{"tenant": "public", "namespace": ns, "topic": "created"}
	_, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "pulsar.delete_topic", Params: del})
	if err == nil || !strings.Contains(err.Error(), "billing has 2 unacknowledged") {
		t.Fatalf("delete with backlog: %v", err)
	}
	if _, err := c.Do(ctx, "POST", "/admin/v2/persistent/public/"+ns+"/created/subscription/billing/skip_all", []byte{}, nil); err != nil {
		t.Fatal(err)
	}
	providertest.Cycle(t, p, conn, "pulsar.delete_topic", del, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "pulsar.delete_topic", del); !pl.Noop {
		t.Fatal("deleting a deleted topic is a noop")
	}
}

func found(o *provider.Observation, ns string) bool {
	for _, e := range o.Entities {
		if e.Type == "pulsar.subscription" && e.Name == "created/billing" && strings.Contains(e.ProviderRef, ns) && e.ObservedState["backlog"] == int64(2) {
			return true
		}
	}
	return false
}
