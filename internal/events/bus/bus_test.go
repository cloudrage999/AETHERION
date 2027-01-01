package bus_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/events/bus"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/db/dbtest"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

func setup(t *testing.T) (*db.DB, string) {
	url := dbtest.Fresh(t, "bus")
	ctx := context.Background()
	d, err := db.Open(ctx, url, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tenant := ids.New()
	if err := d.System(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO cells(id,name) VALUES ('c1','c1')`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO organizations(id,slug,name,cell_id) VALUES ($1,'t1','T1','c1')`, tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return d, tenant
}

// twoNodes runs two dispatchers (two aetherd nodes) on one database, each with its own bus
// connection. Node A delivers the outbox; a browser on node B must still see the event.
func twoNodes(t *testing.T, mk func() events.Bus) {
	d, tenant := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, b := &events.Dispatcher{DB: d, Log: log}, &events.Dispatcher{DB: d, Log: log}
	ba, bb := mk(), mk()
	defer ba.Close()
	defer bb.Close()
	a.UseBus(ctx, ba)
	b.UseBus(ctx, bb)
	live, stop := b.Listen(tenant)
	defer stop()
	time.Sleep(1500 * time.Millisecond) // let the receivers attach (Kafka: offsets at end)
	var id string
	if err := d.InTenant(ctx, tenant, func(tx pgx.Tx) error {
		var err error
		id, err = events.Publish(ctx, tx, tenant, "c1", "change.created", "corr-1", "", map[string]any{"change_id": "chg-1", "operation": "op"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := a.DeliverBatch(ctx, 10); err != nil || n != 1 {
		t.Fatalf("deliver: %d %v", n, err)
	}
	select {
	case e := <-live:
		if e.ID != id || e.Type != "change.created" || !strings.Contains(string(e.Payload), "chg-1") {
			t.Fatalf("event %+v", e)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("node B did not receive the event through the bus")
	}
	// Delivered once: a second batch publishes nothing again (inbox dedup per bus consumer).
	if n, _ := a.DeliverBatch(ctx, 10); n != 0 {
		t.Fatal("event delivered twice")
	}
}

func TestKafkaBus(t *testing.T) {
	brokers := os.Getenv("AETHER_TEST_KAFKA")
	if brokers == "" {
		t.Skip("AETHER_TEST_KAFKA not set (scripts/test-targets.sh data)")
	}
	topic := "aetherion-events-test-" + uniq()
	twoNodes(t, func() events.Bus {
		k, err := bus.NewKafka(strings.Split(brokers, ","), topic)
		if err != nil {
			t.Fatal(err)
		}
		return k
	})
	// An external consumer sees the envelope with headers.
	cl, _ := kgo.NewClient(kgo.SeedBrokers(brokers), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	defer cl.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fs := cl.PollFetches(ctx)
	recs := fs.Records()
	if len(recs) != 1 {
		t.Fatalf("records: %d %v", len(recs), fs.Errors())
	}
	var e events.Event
	_ = json.Unmarshal(recs[0].Value, &e)
	hdr := map[string]string{}
	for _, h := range recs[0].Headers {
		hdr[h.Key] = string(h.Value)
	}
	if hdr["event-id"] != e.ID || hdr["event-type"] != "change.created" || string(recs[0].Key) != e.TenantID {
		t.Fatalf("headers %v key %s", hdr, recs[0].Key)
	}
}

func TestNATSBus(t *testing.T) {
	url := os.Getenv("AETHER_TEST_NATS")
	if url == "" {
		t.Skip("AETHER_TEST_NATS not set (scripts/test-targets.sh data)")
	}
	prefix := "aetest" + uniq()
	stream := "AETEST_" + strings.ToUpper(prefix)
	twoNodes(t, func() events.Bus {
		n, err := bus.NewNATS(context.Background(), url, stream, prefix)
		if err != nil {
			t.Fatal(err)
		}
		return n
	})
	// JetStream kept the event and drops a duplicate publish of the same id.
	nc, _ := nats.Connect(url)
	defer nc.Close()
	n, _ := bus.NewNATS(context.Background(), url, stream, prefix)
	defer n.Close()
	e := events.Event{ID: "dup-1", Type: "change.created", TenantID: "t", Payload: json.RawMessage(`{}`)}
	_ = n.Publish(context.Background(), e)
	_ = n.Publish(context.Background(), e)
	js, _ := nc.JetStream()
	info, err := js.StreamInfo(stream)
	if err != nil || info.State.Msgs != 2 { // the delivered event + one copy of dup-1
		t.Fatalf("stream state: %v %+v", err, info)
	}
}

// TestKafkaNoGaps: the receiver must not miss events published while it is still discovering
// a brand-new topic, or while it is reconnecting. Starting at the end of the topic lost both
// (seen in CI as "node B did not receive the event through the bus").
func TestKafkaNoGaps(t *testing.T) {
	brokers := os.Getenv("AETHER_TEST_KAFKA")
	if brokers == "" {
		t.Skip("AETHER_TEST_KAFKA not set (scripts/test-targets.sh data)")
	}
	k, err := bus.NewKafka(strings.Split(brokers, ","), "aetherion-events-gap-"+uniq())
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	got := make(chan string, 16)
	run := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			for ctx.Err() == nil { // as the dispatcher does
				if err := k.Run(ctx, func(e events.Event) { got <- e.ID }); err != nil && ctx.Err() == nil {
					t.Log("receiver restarts:", err)
					time.Sleep(200 * time.Millisecond)
				}
			}
		}()
		return func() { cancel(); <-done }
	}
	pub := func(id string) {
		if err := k.Publish(context.Background(), events.Event{ID: id, TenantID: "t1", Type: "x.y"}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(ids ...string) {
		for _, id := range ids {
			select {
			case g := <-got:
				if g != id {
					t.Fatalf("got %s, want %s", g, id)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("%s was not received", id)
			}
		}
	}
	stop := run()
	pub("e1") // no wait: the topic does not exist yet when the receiver starts
	want("e1")
	stop()
	pub("e2") // published while no receiver runs, as during a reconnect
	stop = run()
	defer func() { stop() }()
	pub("e3")
	want("e2", "e3")
	select {
	case g := <-got:
		t.Fatalf("replayed after resume: %s", g)
	case <-time.After(2 * time.Second):
	}
}

// uniq names a fresh topic. ids.New() is time-ordered, so its first characters repeat within
// a minute and repeated runs (-count) would share a topic; its last 12 are random.
func uniq() string { id := ids.New(); return id[len(id)-12:] }
