package rabbitmq

import (
	"context"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveRabbitMQ(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	u := providertest.Env(t, "AETHER_TEST_RABBITMQ", "scripts/test-targets.sh data")
	conn := provider.Connection{ID: "rmq", Config: map[string]any{"url": u, "user": "aeth"}, Secret: providertest.Env(t, "AETHER_TEST_RABBITMQ_PASSWORD", "")}
	ctx := context.Background()
	// The management API can take a while after the port opens.
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 60 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong password: %v", err)
	}
	c, _ := newClient(conn)
	_, _ = c.do(ctx, "DELETE", "/queues/%2F/orders", nil, nil) // leftovers of an interrupted run
	providertest.Refused(t, p, conn, "rabbitmq.declare_queue", map[string]any{"queue": "amq.mine"})
	q := map[string]any{"queue": "orders", "type": "quorum", "max_length": 1000}
	pl, _ := providertest.Cycle(t, p, conn, "rabbitmq.declare_queue", q, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("create: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "rabbitmq.declare_queue", q); !pl.Noop {
		t.Fatal("same declaration is a noop")
	}
	providertest.Refused(t, p, conn, "rabbitmq.declare_queue", map[string]any{"queue": "orders", "type": "classic"})
	for i := 0; i < 3; i++ {
		if _, err := c.do(ctx, "POST", "/exchanges/%2F/amq.default/publish", map[string]any{"properties": map[string]any{}, "routing_key": "orders",
			"payload": "order", "payload_encoding": "string"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	// The server-side guard (if-empty) refuses at once, even before statistics catch up.
	if _, err := p.Apply(ctx, conn, provider.ChangeRequest{Operation: "rabbitmq.delete_queue", Params: map[string]any{"queue": "orders"}}); err == nil {
		t.Fatal("deleting a non-empty queue without force must fail at the server")
	}
	// Statistics lag by several seconds; wait until they show the messages.
	for i := 0; ; i++ {
		qq, err := c.queue(ctx, params{vhost: "/", queue: "orders"})
		if err == nil && qq != nil && qq.Messages >= 3 {
			break
		}
		if i > 30 {
			t.Fatalf("queue statistics never showed the messages: %+v %v", qq, err)
		}
		time.Sleep(time.Second)
	}
	_, n := providertest.Discover(t, p, conn)
	if n["rabbitmq.cluster"] != 1 || n["rabbitmq.node"] < 1 || n["rabbitmq.vhost"] < 1 || n["topic"] < 1 {
		t.Fatalf("discovered: %v", n)
	}
	providertest.Refused(t, p, conn, "rabbitmq.delete_queue", map[string]any{"queue": "orders"})
	pl, _ = providertest.Cycle(t, p, conn, "rabbitmq.delete_queue", map[string]any{"queue": "orders", "force": true}, provider.Verified)
	if len(pl.Warnings) == 0 {
		t.Fatal("losing messages warns")
	}
}
