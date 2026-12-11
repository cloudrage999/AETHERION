// Package bus implements external event brokers for the outbox dispatcher: Kafka/Redpanda
// (franz-go) and NATS JetStream. Both carry the full event envelope as JSON with the event id
// as message key/id, so consumers can deduplicate; JetStream also deduplicates server-side
// within its duplicate window. Events are published only after they were committed to the
// outbox, and a failed publish is retried by the outbox.
package bus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/aetherion/aetherion/internal/events"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,200}$`)

// Kafka publishes to one topic keyed by tenant (per-tenant ordering) and reads it back
// without a consumer group, so every node sees every event.
type Kafka struct {
	topic string
	pub   *kgo.Client
	brk   []string
}

// NewKafka connects a producer. The topic must exist (or the cluster must auto-create it).
func NewKafka(brokers []string, topic string) (*Kafka, error) {
	if len(brokers) == 0 || !nameRe.MatchString(topic) {
		return nil, errors.New("kafka bus needs brokers and a topic name")
	}
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.RequiredAcks(kgo.AllISRAcks()), kgo.ProducerLinger(5*time.Millisecond),
		kgo.AllowAutoTopicCreation())
	if err != nil {
		return nil, err
	}
	return &Kafka{topic: topic, pub: cl, brk: brokers}, nil
}

// Name identifies the bus.
func (k *Kafka) Name() string { return "kafka:" + k.topic }

// Publish produces the envelope synchronously.
func (k *Kafka) Publish(ctx context.Context, e events.Event) error {
	b, _ := json.Marshal(e)
	r := &kgo.Record{Topic: k.topic, Key: []byte(e.TenantID), Value: b, Headers: []kgo.RecordHeader{
		{Key: "event-id", Value: []byte(e.ID)}, {Key: "event-type", Value: []byte(e.Type)}, {Key: "schema-version", Value: []byte(fmt.Sprint(e.SchemaVersion))}}}
	return k.pub.ProduceSync(ctx, r).FirstErr()
}

// Run consumes the topic from its end, without a group, until ctx ends.
func (k *Kafka) Run(ctx context.Context, fn func(events.Event)) error {
	cl, err := kgo.NewClient(kgo.SeedBrokers(k.brk...), kgo.ConsumeTopics(k.topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()))
	if err != nil {
		return err
	}
	defer cl.Close()
	for {
		fs := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errs := fs.Errors(); len(errs) > 0 {
			return errs[0].Err
		}
		fs.EachRecord(func(r *kgo.Record) {
			var e events.Event
			if json.Unmarshal(r.Value, &e) == nil && e.ID != "" {
				fn(e)
			}
		})
	}
}

// Close releases the producer.
func (k *Kafka) Close() error { k.pub.Close(); return nil }

// NATS publishes to JetStream subjects <prefix>.<tenant>.<type> captured by one stream.
type NATS struct {
	nc     *nats.Conn
	js     jetstream.JetStream
	prefix string
}

// NewNATS connects and ensures the stream exists.
func NewNATS(ctx context.Context, url, stream, prefix string, opts ...nats.Option) (*NATS, error) {
	if !nameRe.MatchString(stream) || strings.ContainsAny(prefix, " *>") || prefix == "" {
		return nil, errors.New("nats bus needs a stream name and a subject prefix")
	}
	nc, err := nats.Connect(url, append([]nats.Option{nats.Name("aetherd"), nats.MaxReconnects(-1)}, opts...)...)
	if err != nil {
		return nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if _, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{Name: stream, Subjects: []string{prefix + ".>"}, Storage: jetstream.FileStorage,
		MaxAge: 7 * 24 * time.Hour, Duplicates: 10 * time.Minute}); err != nil {
		nc.Close()
		return nil, err
	}
	return &NATS{nc: nc, js: js, prefix: prefix}, nil
}

// Name identifies the bus.
func (n *NATS) Name() string { return "nats:" + n.prefix }

func (n *NATS) subject(e events.Event) string {
	return n.prefix + "." + e.TenantID + "." + e.Type
}

// Publish sends with the event id as Nats-Msg-Id, so a re-publish within the duplicate
// window is dropped by the server.
func (n *NATS) Publish(ctx context.Context, e events.Event) error {
	b, _ := json.Marshal(e)
	_, err := n.js.Publish(ctx, n.subject(e), b, jetstream.WithMsgID(e.ID))
	return err
}

// Run subscribes to every subject under the prefix (core subscription: live fan-out only).
func (n *NATS) Run(ctx context.Context, fn func(events.Event)) error {
	sub, err := n.nc.Subscribe(n.prefix+".>", func(m *nats.Msg) {
		var e events.Event
		if json.Unmarshal(m.Data, &e) == nil && e.ID != "" {
			fn(e)
		}
	})
	if err != nil {
		return err
	}
	<-ctx.Done()
	return sub.Unsubscribe()
}

// Close drains the connection.
func (n *NATS) Close() error { return n.nc.Drain() }
