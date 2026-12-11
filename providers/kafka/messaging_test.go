package kafka

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestDLQNames(t *testing.T) {
	for in, want := range map[string]string{"orders.dlq": "orders", "orders-dlt": "orders", "orders.DLT": "orders"} {
		if got, ok := dlqSource(in); !ok || got != want {
			t.Fatalf("%s -> %s %v", in, got, ok)
		}
	}
	if _, ok := dlqSource(".dlq"); ok {
		t.Fatal("a bare suffix is not a dead-letter topic")
	}
}

// TestLiveMessaging covers exploration, lag, peeks and replay on Kafka and Redpanda (CAP-DAT-009/010).
func TestLiveMessaging(t *testing.T) {
	for _, env := range []string{"AETHER_TEST_KAFKA", "AETHER_TEST_REDPANDA"} {
		t.Run(env, func(t *testing.T) {
			addr := os.Getenv(env)
			if addr == "" {
				t.Skip(env + " not set (scripts/test-targets.sh data)")
			}
			messaging(t, addr, provider.Connection{ID: env, Config: map[string]any{"brokers": []any{addr}}})
		})
	}
}

func messaging(t *testing.T, addr string, conn provider.Connection) {
	p := New()
	ctx := context.Background()
	main := "pay-" + time.Now().UTC().Format("150405.000")
	dlq := main + ".dlq"
	group := "settle-" + time.Now().UTC().Format("150405.000")
	cl, err := kgo.NewClient(kgo.SeedBrokers(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	adm := kadm.NewClient(cl)
	if _, err := adm.CreateTopics(ctx, 1, 1, nil, main, dlq); err != nil {
		t.Fatal(err)
	}
	var recs []*kgo.Record
	for i := 0; i < 5; i++ {
		recs = append(recs, &kgo.Record{Topic: dlq, Key: []byte{byte('a' + i)}, Value: []byte(`{"payment":` + string(rune('0'+i)) + `,"note":"ok"}`),
			Headers: []kgo.RecordHeader{{Key: "error", Value: []byte("timeout")}}})
	}
	recs = append(recs, &kgo.Record{Topic: dlq, Value: []byte{0xff, 0xfe, 0x00, 0x01}})
	for i := 0; i < 3; i++ {
		recs = append(recs, &kgo.Record{Topic: main, Value: []byte("payment")})
	}
	if err := cl.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		t.Fatal(err)
	}
	// A group that has processed one message of the main topic: lag 2.
	if _, err := adm.CommitOffsets(ctx, group, kadm.OffsetsFromRecords(kgo.Record{Topic: main, Partition: 0, Offset: 0})); err != nil {
		t.Fatal(err)
	}

	before, _ := adm.ListGroups(ctx)
	ov, err := p.MsgOverview(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	var dm, dd *provider.Destination
	for i := range ov.Destinations {
		switch ov.Destinations[i].Name {
		case main:
			dm = &ov.Destinations[i]
		case dlq:
			dd = &ov.Destinations[i]
		}
	}
	if dm == nil || dd == nil || dm.Messages != 3 || dd.Messages != 6 || dm.DeadLetterTarget != dlq || len(dd.DeadLetterFor) != 1 {
		t.Fatalf("destinations: %+v %+v", dm, dd)
	}
	var lag int64 = -1
	for _, g := range ov.Groups {
		if g.Name == group {
			lag = g.Lag
		}
	}
	if lag != 2 {
		t.Fatalf("lag of %s = %d (%+v)", group, lag, ov.Groups)
	}

	pk, err := p.MsgPeek(ctx, conn, provider.PeekRequest{Destination: dlq, Limit: 10, MaxPayloadBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(pk.Messages) != 6 || pk.Messages[0].Headers["error"] != "timeout" || !pk.Messages[0].Truncated || pk.Messages[0].Size <= 10 || pk.Messages[5].Encoding != "base64" {
		t.Fatalf("peek: %+v", pk.Messages)
	}
	off, part := int64(3), int32(0)
	pk, err = p.MsgPeek(ctx, conn, provider.PeekRequest{Destination: dlq, Partition: &part, Offset: &off, Limit: 2})
	if err != nil || len(pk.Messages) != 2 || pk.Messages[0].Offset != 3 || pk.Messages[0].Key != "d" {
		t.Fatalf("peek from offset: %+v %v", pk, err)
	}
	after, _ := adm.ListGroups(ctx)
	if len(after) != len(before) {
		t.Fatalf("a peek must not create consumer groups: %v -> %v", before.Groups(), after.Groups())
	}

	// Replay three dead letters back to the main topic, then again: the second is a noop.
	rp := map[string]any{"source_topic": dlq, "from_offset": 1, "to_offset": 4, "target_topic": main}
	pl, _ := providertest.Cycle(t, p, conn, opReplay, rp, provider.Verified)
	if pl.Facts["to_replay"] != 3 {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, opReplay, rp); !pl.Noop {
		t.Fatalf("second replay must be a noop: %+v", pl)
	}
	pk, _ = p.MsgPeek(ctx, conn, provider.PeekRequest{Destination: main, Limit: 3})
	if len(pk.Messages) != 3 || pk.Messages[0].Headers[replayHeader] != dlq+"/0/1" || pk.Messages[0].Headers["error"] != "timeout" || pk.Messages[0].Key != "b" {
		t.Fatalf("replayed: %+v", pk.Messages)
	}
	providertest.Refused(t, p, conn, opReplay, map[string]any{"source_topic": dlq, "from_offset": 4, "to_offset": 50, "target_topic": main})
	providertest.Refused(t, p, conn, opReplay, map[string]any{"source_topic": dlq, "from_offset": 0, "to_offset": 2, "target_topic": dlq})
	_, _ = adm.DeleteTopics(ctx, main, dlq)
	_, _ = adm.DeleteGroup(ctx, group)
}
