package provider

import (
	"context"
	"encoding/base64"
	"time"
	"unicode/utf8"
)

// MessagingExplorer is implemented by brokers whose topics and queues can be browsed
// (CAP-DAT-009, CAP-DAT-010). Both calls are reads: an overview never consumes, and a peek
// uses the least invasive method the broker offers and says which one it used.
type MessagingExplorer interface {
	MsgOverview(ctx context.Context, c Connection) (*MsgOverview, error)
	MsgPeek(ctx context.Context, c Connection, req PeekRequest) (*PeekResult, error)
}

// MsgOverview lists destinations (topics or queues) and consumers with their lag.
type MsgOverview struct {
	ObservedAt   time.Time       `json:"observed_at"`
	Destinations []Destination   `json:"destinations"`
	Groups       []ConsumerGroup `json:"groups"`
	Notes        []string        `json:"notes,omitempty"`
}

// Destination is a topic or a queue.
type Destination struct {
	// Namespace is the RabbitMQ virtual host or the Pulsar tenant/namespace; empty for Kafka.
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	Kind       string `json:"kind"` // topic | queue
	Partitions int    `json:"partitions,omitempty"`
	Messages   int64  `json:"messages"` // retained messages (topic) or messages ready (queue)
	Unacked    int64  `json:"unacked,omitempty"`
	Consumers  int    `json:"consumers"`
	// DeadLetterTarget is where this destination's rejected messages go, when the broker says.
	DeadLetterTarget string `json:"dead_letter_target,omitempty"`
	// DeadLetterFor lists destinations that dead-letter into this one.
	DeadLetterFor []string `json:"dead_letter_for,omitempty"`
}

// ConsumerGroup is a consumer group (Kafka) or the consumers of a queue (RabbitMQ).
type ConsumerGroup struct {
	Name    string     `json:"name"`
	State   string     `json:"state,omitempty"`
	Members int        `json:"members"`
	Lag     int64      `json:"lag"`
	Lags    []GroupLag `json:"lags,omitempty"`
}

// GroupLag is the lag of a group on one partition.
type GroupLag struct {
	Topic     string `json:"topic"`
	Partition int32  `json:"partition"`
	Committed int64  `json:"committed"`
	End       int64  `json:"end"`
	Lag       int64  `json:"lag"`
}

// PeekRequest selects messages to look at.
type PeekRequest struct {
	Namespace   string `json:"namespace,omitempty"`
	Destination string `json:"destination"`
	// Partition and Offset select a start position on a partitioned log. Without Offset the
	// peek reads the last Limit messages of each partition.
	Partition *int32 `json:"partition,omitempty"`
	Offset    *int64 `json:"offset,omitempty"`
	Limit     int    `json:"limit"`
	// MaxPayloadBytes truncates each payload; the size is still reported.
	MaxPayloadBytes int `json:"max_payload_bytes"`
}

// PeekResult is what a peek saw.
type PeekResult struct {
	Destination string    `json:"destination"`
	Method      string    `json:"method"` // how the messages were read, including side effects
	Messages    []Message `json:"messages"`
}

// Message is one message. Payloads are UTF-8 text when valid, otherwise base64.
type Message struct {
	Partition int32             `json:"partition,omitempty"`
	Offset    int64             `json:"offset,omitempty"`
	Key       string            `json:"key,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Timestamp *time.Time        `json:"timestamp,omitempty"`
	Size      int               `json:"size"`
	Encoding  string            `json:"encoding"` // utf8 | base64
	Payload   string            `json:"payload"`
	Truncated bool              `json:"truncated,omitempty"`
	// Redelivered is set when the broker marks the message as delivered before.
	Redelivered bool `json:"redelivered,omitempty"`
}

// SetPayload fills a message's payload fields from raw bytes, truncated to max bytes.
func (m *Message) SetPayload(b []byte, max int) {
	m.Size = len(b)
	if max > 0 && len(b) > max {
		b, m.Truncated = b[:max], true
	}
	if utf8.Valid(b) || m.Truncated && utf8.Valid(trimRune(b)) {
		m.Encoding, m.Payload = "utf8", string(trimRune(b))
		return
	}
	m.Encoding, m.Payload = "base64", base64.StdEncoding.EncodeToString(b)
}

// trimRune drops a partial UTF-8 sequence that truncation left at the end.
func trimRune(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

// Clamp bounds a peek request to safe bounds.
func (r *PeekRequest) Clamp() {
	if r.Limit < 1 || r.Limit > 100 {
		r.Limit = 20
	}
	if r.MaxPayloadBytes < 1 || r.MaxPayloadBytes > 64<<10 {
		r.MaxPayloadBytes = 4 << 10
	}
}
