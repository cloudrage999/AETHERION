package rabbitmq

import (
	"context"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveMessaging: dead-letter routes, peeks that requeue, and a confirmed redrive (CAP-DAT-009/010).
func TestLiveMessaging(t *testing.T) {
	p := New()
	u := providertest.Env(t, "AETHER_TEST_RABBITMQ", "scripts/test-targets.sh data")
	conn := provider.Connection{ID: "rmq", Config: map[string]any{"url": u, "user": "aeth"}, Secret: providertest.Env(t, "AETHER_TEST_RABBITMQ_PASSWORD", "")}
	ctx := context.Background()
	sfx := time.Now().UTC().Format("150405.000")
	work, dlq, dlx := "work-"+sfx, "work-"+sfx+".dlq", "dlx-"+sfx

	ac, ch, err := dial(conn, "/")
	if err != nil {
		t.Fatal(err)
	}
	defer ac.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ch.ExchangeDeclare(dlx, "direct", false, true, false, false, nil))
	_, err = ch.QueueDeclare(dlq, false, false, false, false, nil)
	must(err)
	must(ch.QueueBind(dlq, work, dlx, false, nil))
	_, err = ch.QueueDeclare(work, false, false, false, false, amqp.Table{"x-dead-letter-exchange": dlx})
	must(err)
	defer func() {
		_, _ = ch.QueueDelete(work, false, false, false)
		_, _ = ch.QueueDelete(dlq, false, false, false)
		_ = ch.ExchangeDelete(dlx, false, false)
	}()
	// Five messages are rejected by a consumer and land in the dead-letter queue.
	for i := 0; i < 5; i++ {
		must(ch.PublishWithContext(ctx, "", work, false, false, amqp.Publishing{Body: []byte(`{"job":` + string(rune('0'+i)) + `}`), Headers: amqp.Table{"tenant": "acme"}}))
	}
	for i := 0; i < 5; i++ {
		var d amqp.Delivery
		var ok bool
		for j := 0; j < 50 && !ok; j++ {
			d, ok, err = ch.Get(work, false)
			must(err)
			if !ok {
				time.Sleep(50 * time.Millisecond)
			}
		}
		if !ok {
			t.Fatal("message not delivered")
		}
		must(d.Reject(false))
	}
	n := 0
	for i := 0; i < 50 && n != 5; i++ {
		n, _, err = depth(conn, "/", dlq)
		must(err)
		time.Sleep(50 * time.Millisecond)
	}
	if n != 5 {
		t.Fatalf("dead letters: %d", n)
	}

	// The management API refreshes its statistics every few seconds.
	var src, dst *provider.Destination
	for i := 0; i < 30; i++ {
		ov, err := p.MsgOverview(ctx, conn)
		must(err)
		for j := range ov.Destinations {
			switch ov.Destinations[j].Name {
			case work:
				src = &ov.Destinations[j]
			case dlq:
				dst = &ov.Destinations[j]
			}
		}
		if dst != nil && dst.Messages == 5 {
			break
		}
		time.Sleep(time.Second)
	}
	if src == nil || dst == nil || src.DeadLetterTarget != dlq || len(dst.DeadLetterFor) != 1 || dst.Messages != 5 || dst.Namespace != "/" {
		t.Fatalf("overview: %+v %+v", src, dst)
	}

	pk, err := p.MsgPeek(ctx, conn, provider.PeekRequest{Destination: dlq, Limit: 3, MaxPayloadBytes: 5})
	must(err)
	if len(pk.Messages) != 3 || pk.Messages[0].Headers["tenant"] != "acme" || !pk.Messages[0].Truncated || pk.Messages[0].Size != 9 || pk.Messages[0].Key != work {
		t.Fatalf("peek: %+v", pk.Messages)
	}
	if n, _, _ := depth(conn, "/", dlq); n != 5 {
		t.Fatalf("a peek must requeue: %d left", n)
	}

	providertest.Refused(t, p, conn, opRedrive, map[string]any{"queue": dlq, "target_queue": "missing-" + sfx})
	providertest.Refused(t, p, conn, opRedrive, map[string]any{"queue": dlq, "target_queue": dlq})
	// Move two, then the rest.
	_, vr := providertest.Cycle(t, p, conn, opRedrive, map[string]any{"queue": dlq, "target_queue": work, "max_messages": 2}, provider.Inconclusive)
	if vr.Checks[1].Passed {
		t.Fatalf("partial move: %+v", vr)
	}
	pl, _ := providertest.Cycle(t, p, conn, opRedrive, map[string]any{"queue": dlq, "target_queue": work}, provider.Verified)
	if pl.Facts["to_move"] != 3 {
		t.Fatalf("plan: %+v", pl.Facts)
	}
	if pl := providertest.Plan(t, p, conn, opRedrive, map[string]any{"queue": dlq, "target_queue": work}); !pl.Noop {
		t.Fatal("an empty source is a noop")
	}
	if n, _, _ := depth(conn, "/", work); n != 5 {
		t.Fatalf("work queue holds %d", n)
	}
	d, ok, err := ch.Get(work, true)
	must(err)
	if !ok || d.Headers[redriveHeader] != dlq || d.Headers["tenant"] != "acme" {
		t.Fatalf("redriven message: %+v", d.Headers)
	}
}
