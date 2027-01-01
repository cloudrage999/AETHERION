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
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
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

	mu     sync.Mutex
	from   int64               // consume records produced at or after this time (Unix ms)
	recent map[string]struct{} // event ids delivered lately, to drop replays after a resume
	order  []string
}

// skew is how far before the receiver's start it reads, for producers whose clocks run a
// little behind this node's. Replays that this causes are dropped by event id.
const skew = 5 * time.Second

// NewKafka connects a producer and makes sure the topic exists.
func NewKafka(brokers []string, topic string) (*Kafka, error) {
	if len(brokers) == 0 || !nameRe.MatchString(topic) {
		return nil, errors.New("kafka bus needs brokers and a topic name")
	}
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.RequiredAcks(kgo.AllISRAcks()), kgo.ProducerLinger(5*time.Millisecond),
		kgo.AllowAutoTopicCreation())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ensureTopic(ctx, cl, topic); err != nil {
		cl.Close()
		return nil, err
	}
	return &Kafka{topic: topic, pub: cl, brk: brokers}, nil
}

// ensureTopic creates the topic if it is missing (broker defaults for partitions and
// replication) and waits until every partition has a leader. Receivers then start on a topic
// that exists: a receiver that had to discover a topic created by the first publish could
// resolve its start offset after that record and miss it (seen in CI on a fresh broker).
// Where the cluster refuses topic creation, the topic must already exist.
func ensureTopic(ctx context.Context, cl *kgo.Client, topic string) error {
	adm := kadm.NewClient(cl)
	_, cerr := adm.CreateTopic(ctx, -1, -1, nil, topic)
	for {
		md, err := adm.Metadata(ctx, topic)
		if err == nil {
			if t, ok := md.Topics[topic]; ok && t.Err == nil && len(t.Partitions) > 0 {
				ready := true
				for _, p := range t.Partitions {
					if p.Err != nil || p.Leader < 0 {
						ready = false
					}
				}
				if ready {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			if cerr != nil && !errors.Is(cerr, kerr.TopicAlreadyExists) {
				return fmt.Errorf("kafka topic %s: %w", topic, cerr)
			}
			return fmt.Errorf("kafka topic %s has no leader yet: %w", topic, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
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

// Run consumes the topic without a group until ctx ends. It reads from records produced at
// or after the first Run started (less a clock-skew margin), not from the end of the topic:
// starting "at the end" lost events published while the receiver was still discovering a new
// topic, and events published during a reconnect. After an error, the next Run resumes from
// the last record it delivered; replayed records are dropped by event id.
func (k *Kafka) Run(ctx context.Context, fn func(events.Event)) error {
	k.mu.Lock()
	if k.from == 0 {
		k.from = time.Now().Add(-skew).UnixMilli()
	}
	from := k.from
	k.mu.Unlock()
	start, err := k.startOffsets(ctx, from)
	if err != nil {
		return err
	}
	cl, err := kgo.NewClient(kgo.SeedBrokers(k.brk...), kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{k.topic: start}),
		kgo.ConsumeResetOffset(kgo.NewOffset().AfterMilli(from)), kgo.MetadataMinAge(time.Second), kgo.MetadataMaxAge(30*time.Second))
	if err != nil {
		return err
	}
	defer cl.Close()
	look := time.Now()
	for {
		if time.Since(look) > partitionsEvery {
			look = time.Now()
			k.addPartitions(ctx, cl, start)
		}
		poll, stop := context.WithTimeout(ctx, partitionsEvery)
		fs := cl.PollFetches(poll)
		stop()
		if ctx.Err() != nil {
			return nil
		}
		if poll.Err() != nil && fs.NumRecords() == 0 {
			continue // nothing was published meanwhile
		}
		if errs := fs.Errors(); len(errs) > 0 {
			return errs[0].Err
		}
		fs.EachRecord(func(r *kgo.Record) {
			var e events.Event
			if json.Unmarshal(r.Value, &e) != nil || e.ID == "" || !k.first(e.ID, r.Timestamp) {
				return
			}
			fn(e)
		})
	}
}

// startOffsets finds where reading starts in each partition: at the first record from that time on,
// or at the end. "The end" has to be known before the search by time. The other way round (which is
// what a client does by itself when a search by time finds nothing) a record that is published
// between the two is skipped.
func (k *Kafka) startOffsets(ctx context.Context, fromMilli int64) (map[int32]kgo.Offset, error) {
	adm := kadm.NewClient(k.pub)
	end, err := adm.ListEndOffsets(ctx, k.topic)
	if err == nil {
		err = end.Error()
	}
	if err != nil {
		return nil, fmt.Errorf("kafka topic %s: %w", k.topic, err)
	}
	since, err := adm.ListOffsetsAfterMilli(ctx, fromMilli, k.topic)
	if err == nil {
		err = since.Error()
	}
	if err != nil {
		return nil, fmt.Errorf("kafka topic %s: %w", k.topic, err)
	}
	out := map[int32]kgo.Offset{}
	end.Each(func(o kadm.ListedOffset) {
		at := o.Offset
		if s, ok := since.Lookup(k.topic, o.Partition); ok && s.Offset >= 0 {
			at = min(at, s.Offset)
		}
		out[o.Partition] = kgo.NewOffset().At(at)
	})
	return out, nil
}

// partitionsEvery is how often Run looks for partitions that were added to the topic.
const partitionsEvery = 30 * time.Second

// addPartitions starts reading partitions that were added since, from their first record.
func (k *Kafka) addPartitions(ctx context.Context, cl *kgo.Client, known map[int32]kgo.Offset) {
	md, err := kadm.NewClient(k.pub).Metadata(ctx, k.topic)
	if err != nil {
		return // the next look tries again
	}
	add := map[int32]kgo.Offset{}
	for p := range md.Topics[k.topic].Partitions {
		if _, ok := known[p]; !ok {
			add[p] = kgo.NewOffset().AtStart()
			known[p] = add[p]
		}
	}
	if len(add) > 0 {
		cl.AddConsumePartitions(map[string]map[int32]kgo.Offset{k.topic: add})
	}
}

// first records a delivered event and reports whether it was new.
func (k *Kafka) first(id string, ts time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, dup := k.recent[id]; dup {
		return false
	}
	if k.recent == nil {
		k.recent = map[string]struct{}{}
	}
	k.recent[id] = struct{}{}
	k.order = append(k.order, id)
	if len(k.order) > 4096 {
		delete(k.recent, k.order[0])
		k.order = k.order[1:]
	}
	if ms := ts.Add(-skew).UnixMilli(); ms > k.from {
		k.from = ms // a later Run resumes here
	}
	return true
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
