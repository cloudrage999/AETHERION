package kafka

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	providertest.Describe(t, New())
	if _, err := parseConfig(map[string]any{"brokers": []any{"b:9092"}, "sasl_mechanism": "plain", "user": "u"}); err == nil {
		t.Fatal("SASL PLAIN without TLS must be refused")
	}
}

// Both Apache Kafka and Redpanda are tested with the same scenario.
func TestLiveBrokers(t *testing.T) {
	for _, env := range []string{"AETHER_TEST_KAFKA", "AETHER_TEST_REDPANDA"} {
		t.Run(env, func(t *testing.T) {
			addr := os.Getenv(env)
			if addr == "" {
				t.Skip(env + " not set (scripts/test-targets.sh data)")
			}
			scenario(t, provider.Connection{ID: env, Config: map[string]any{"brokers": []any{addr}}})
		})
	}
}

func scenario(t *testing.T, conn provider.Connection) {
	p := New()
	ctx := context.Background()
	topic := "orders-" + time.Now().UTC().Format("150405.000")
	providertest.Refused(t, p, conn, "kafka.create_topic", map[string]any{"topic": "__consumer_offsets", "partitions": 1})
	providertest.Refused(t, p, conn, "kafka.create_topic", map[string]any{"topic": topic, "partitions": 1, "replication_factor": 3})
	providertest.Refused(t, p, conn, "kafka.create_topic", map[string]any{"topic": topic, "partitions": 1, "configs": map[string]any{"unclean.leader.election.enable": "true"}})

	pl, _ := providertest.Cycle(t, p, conn, "kafka.create_topic", map[string]any{"topic": topic, "partitions": 3,
		"configs": map[string]any{"retention.ms": float64(86400000), "cleanup.policy": "delete"}}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("create: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "kafka.create_topic", map[string]any{"topic": topic, "partitions": 3}); !pl.Noop {
		t.Fatal("existing topic is a noop")
	}
	pl, _ = providertest.Cycle(t, p, conn, "kafka.set_topic_config", map[string]any{"topic": topic, "configs": map[string]any{"retention.ms": "3600000"}}, provider.Verified)
	if prev := pl.Facts["previous"].(map[string]string); prev["retention.ms"] != "86400000" {
		t.Fatalf("previous config recorded: %+v", pl.Facts)
	}
	pl, _ = providertest.Cycle(t, p, conn, "kafka.add_partitions", map[string]any{"topic": topic, "partitions": 5}, provider.Verified)
	if len(pl.Warnings) == 0 {
		t.Fatal("adding partitions warns about key ordering")
	}
	providertest.Refused(t, p, conn, "kafka.add_partitions", map[string]any{"topic": topic, "partitions": 2})

	// A consumer group that commits offsets protects the topic from deletion.
	cl, err := kgo.NewClient(kgo.SeedBrokers(conn.Config["brokers"].([]any)[0].(string)), kgo.ConsumerGroup("billing"), kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.DisableAutoCommit())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := cl.ProduceSync(ctx, &kgo.Record{Topic: topic, Value: []byte("order")}).FirstErr(); err != nil {
			t.Fatal(err)
		}
	}
	fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	got := 0
	for got < 4 && fctx.Err() == nil {
		fs := cl.PollFetches(fctx)
		got += fs.NumRecords()
		if got > 0 {
			recs := fs.Records()
			if len(recs) > 0 {
				_ = cl.CommitRecords(ctx, recs[:1]...)
			}
		}
	}
	cancel()
	cl.Close()
	obs, n := providertest.Discover(t, p, conn)
	if n["kafka.cluster"] != 1 || n["kafka.broker"] < 1 || n["topic"] < 1 || n["kafka.consumer_group"] < 1 {
		t.Fatalf("discovered: %v", n)
	}
	found := false
	for _, r := range obs.Relationships {
		if r.Type == "consumes" && r.DstRef[len(r.DstRef)-len(topic):] == topic {
			found = true
		}
	}
	if !found {
		t.Fatal("billing consumes the topic")
	}
	providertest.Refused(t, p, conn, "kafka.delete_topic", map[string]any{"topic": topic})
	providertest.Cycle(t, p, conn, "kafka.delete_topic", map[string]any{"topic": topic, "force": true}, provider.Verified)
}
