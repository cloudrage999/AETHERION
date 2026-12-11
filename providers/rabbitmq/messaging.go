package rabbitmq

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Queue exploration (CAP-DAT-009) and dead-letter redrive (CAP-DAT-010).

type queueStats struct {
	queue
	Ready     int64          `json:"messages_ready"`
	Unacked   int64          `json:"messages_unacknowledged"`
	Effective map[string]any `json:"effective_policy_definition"`
}

func (q queueStats) dlx() (exchange, key string, ok bool) {
	get := func(k string) (string, bool) {
		if v, ok := q.Arguments["x-"+k].(string); ok {
			return v, true
		}
		v, ok := q.Effective[k].(string)
		return v, ok
	}
	exchange, ok = get("dead-letter-exchange")
	key, kok := get("dead-letter-routing-key")
	if !kok {
		key = q.Name
	}
	return exchange, key, ok
}

// MsgOverview lists queues with ready and unacknowledged counts, consumers and dead-letter
// routes resolved through exchange bindings.
func (p *Provider) MsgOverview(ctx context.Context, cn provider.Connection) (*provider.MsgOverview, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var qs []queueStats
	if _, err := c.do(ctx, "GET", "/queues", nil, &qs); err != nil {
		return nil, err
	}
	var exchanges []struct{ Name, Vhost, Type string }
	if _, err := c.do(ctx, "GET", "/exchanges", nil, &exchanges); err != nil {
		return nil, err
	}
	var bindings []struct {
		Source, Vhost, Destination string
		DestinationType            string `json:"destination_type"`
		RoutingKey                 string `json:"routing_key"`
	}
	if _, err := c.do(ctx, "GET", "/bindings", nil, &bindings); err != nil {
		return nil, err
	}
	exType := map[string]string{}
	for _, e := range exchanges {
		exType[e.Vhost+"\x00"+e.Name] = e.Type
	}
	ov := &provider.MsgOverview{ObservedAt: time.Now().UTC(), Destinations: []provider.Destination{}, Groups: []provider.ConsumerGroup{},
		Notes: []string{"Counts come from the management API, which refreshes statistics every few seconds.",
			"A queue's backlog is its ready count; RabbitMQ has no consumer offsets.",
			"Dead-letter routes are resolved from queue arguments and policies through direct and fanout bindings; topic and headers exchanges are not resolved."}}
	idx := map[string]int{}
	for _, q := range qs {
		idx[q.Vhost+"\x00"+q.Name] = len(ov.Destinations)
		ov.Destinations = append(ov.Destinations, provider.Destination{Namespace: q.Vhost, Name: q.Name, Kind: "queue", Messages: q.Ready, Unacked: q.Unacked, Consumers: int(q.Consumers)})
	}
	for _, q := range qs {
		ex, key, ok := q.dlx()
		if !ok {
			continue
		}
		typ := exType[q.Vhost+"\x00"+ex]
		var targets []string
		for _, b := range bindings {
			if b.Vhost != q.Vhost || b.Source != ex || b.DestinationType != "queue" {
				continue
			}
			if typ == "fanout" || (typ == "direct" && b.RoutingKey == key) {
				targets = append(targets, b.Destination)
			}
		}
		if ex == "" { // the default exchange routes by queue name
			targets = []string{key}
		}
		sort.Strings(targets)
		src := &ov.Destinations[idx[q.Vhost+"\x00"+q.Name]]
		for _, t := range targets {
			if i, ok := idx[q.Vhost+"\x00"+t]; ok {
				if src.DeadLetterTarget == "" {
					src.DeadLetterTarget = t
				}
				ov.Destinations[i].DeadLetterFor = append(ov.Destinations[i].DeadLetterFor, q.Name)
			}
		}
	}
	sort.Slice(ov.Destinations, func(i, j int) bool {
		a, b := ov.Destinations[i], ov.Destinations[j]
		return a.Namespace < b.Namespace || a.Namespace == b.Namespace && a.Name < b.Name
	})
	return ov, nil
}

// MsgPeek reads messages through the management API and requeues them.
func (p *Provider) MsgPeek(ctx context.Context, cn provider.Connection, req provider.PeekRequest) (*provider.PeekResult, error) {
	req.Clamp()
	if req.Namespace == "" {
		req.Namespace = "/"
	}
	if !nameRe.MatchString(req.Destination) || len(req.Namespace) > 200 {
		return nil, provider.Business("destination must be a queue name")
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var got []struct {
		Payload      string `json:"payload"`
		PayloadBytes int    `json:"payload_bytes"`
		Encoding     string `json:"payload_encoding"`
		Redelivered  bool   `json:"redelivered"`
		RoutingKey   string `json:"routing_key"`
		Properties   struct {
			Headers   map[string]any `json:"headers"`
			Timestamp int64          `json:"timestamp"`
		} `json:"properties"`
	}
	path := "/queues/" + url.PathEscape(req.Namespace) + "/" + url.PathEscape(req.Destination) + "/get"
	code, err := c.do(ctx, "POST", path, map[string]any{"count": req.Limit, "ackmode": "ack_requeue_true", "encoding": "auto", "truncate": req.MaxPayloadBytes}, &got)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Business("queue %s does not exist", req.Destination), provider.CodeNotFound)
	}
	res := &provider.PeekResult{Destination: req.Destination, Messages: []provider.Message{},
		Method: "management API get with requeue: messages return to the queue marked redelivered, and with active consumers their order can change"}
	for _, g := range got {
		b := []byte(g.Payload)
		if g.Encoding == "base64" {
			if d, err := base64.StdEncoding.DecodeString(g.Payload); err == nil {
				b = d
			}
		}
		m := provider.Message{Key: g.RoutingKey, Redelivered: g.Redelivered}
		m.SetPayload(b, req.MaxPayloadBytes)
		if g.PayloadBytes > m.Size {
			m.Size, m.Truncated = g.PayloadBytes, true
		}
		if g.Properties.Timestamp > 0 {
			ts := time.Unix(g.Properties.Timestamp, 0).UTC()
			m.Timestamp = &ts
		}
		if len(g.Properties.Headers) > 0 {
			m.Headers = map[string]string{}
			for k, v := range g.Properties.Headers {
				m.Headers[k] = fmt.Sprint(v)
			}
		}
		res.Messages = append(res.Messages, m)
	}
	return res, nil
}

// ---- rabbitmq.redrive ----

const (
	opRedrive     = "rabbitmq.redrive"
	redriveHeader = "x-aetherion-redriven-from"
	maxRedrive    = 10000
)

func redriveSpec() provider.OperationSpec {
	return provider.OperationSpec{Name: opRedrive, Title: "Redrive dead letters", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: false,
		Description: "Moves up to max_messages ready messages from a queue (usually a dead-letter queue) to a target queue over AMQP. Each message is " +
			"published with publisher confirms and only then acknowledged on the source, so none is lost; a crash between the two can deliver one twice. " +
			"Verification reads the live source depth.",
		Rollback: "none: consumers of the target may already have processed the messages",
		Params: []provider.ParamSpec{{Name: "vhost", Type: "string", Default: "/"}, {Name: "queue", Type: "string", Required: true, Description: "Source queue"},
			{Name: "target_queue", Type: "string", Required: true}, {Name: "max_messages", Type: "int", Default: 1000, Description: "1-10000"}}}
}

type redrive struct {
	vhost, src, dst string
	max             int
}

func parseRedrive(ps params, r provider.ChangeRequest) (redrive, error) {
	rd := redrive{vhost: ps.vhost, src: ps.queue, dst: provider.StringParam(r.Params, "target_queue"), max: provider.IntParam(r.Params, "max_messages", 1000)}
	if !nameRe.MatchString(rd.dst) || strings.HasPrefix(rd.dst, "amq.") || rd.dst == rd.src {
		return rd, provider.Business("target_queue must be another simple queue name")
	}
	if rd.max < 1 || rd.max > maxRedrive {
		return rd, provider.Business("max_messages must be 1-%d", maxRedrive)
	}
	return rd, nil
}

func amqpURL(cn provider.Connection) (string, error) {
	raw := provider.StringParam(cn.Config, "amqp_url")
	if raw == "" {
		mu, err := url.Parse(provider.StringParam(cn.Config, "url"))
		if err != nil {
			return "", err
		}
		raw = "amqp://" + net.JoinHostPort(mu.Hostname(), "5672")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "amqp" && u.Scheme != "amqps") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("amqp_url must be amqp(s)://host:port without credentials or vhost")
	}
	u.User = url.UserPassword(provider.StringParam(cn.Config, "user"), cn.Secret)
	return u.String(), nil
}

func dial(cn provider.Connection, vhost string) (*amqp.Connection, *amqp.Channel, error) {
	u, err := amqpURL(cn)
	if err != nil {
		return nil, nil, provider.Permanent("invalid amqp_url", err)
	}
	conn, err := amqp.DialConfig(u, amqp.Config{Vhost: vhost, Dial: amqp.DefaultDial(10 * time.Second), Properties: amqp.Table{"connection_name": "aetherion"}})
	if err != nil {
		if strings.Contains(err.Error(), "403") || strings.Contains(strings.ToLower(err.Error()), "access refused") {
			return nil, nil, provider.WithCode(provider.Permanent("AMQP authentication failed", nil), provider.CodeAuth)
		}
		return nil, nil, provider.WithCode(provider.Transient("AMQP endpoint unreachable", err), provider.CodeUnavailable)
	}
	ch, err := conn.Channel()
	if err != nil {
		conn.Close()
		return nil, nil, provider.Transient("AMQP channel failed", err)
	}
	return conn, ch, nil
}

// depth reads a queue's live ready count; a missing queue closes the channel, so each probe
// opens its own.
func depth(cn provider.Connection, vhost, name string) (int, bool, error) {
	conn, ch, err := dial(cn, vhost)
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	q, err := ch.QueueDeclarePassive(name, false, false, false, false, nil)
	if err != nil {
		var ae *amqp.Error
		if errors.As(err, &ae) && ae.Code == amqp.NotFound {
			return 0, false, nil
		}
		return 0, false, provider.Transient("queue probe failed", err)
	}
	return q.Messages, true, nil
}

func planRedrive(ctx context.Context, cn provider.Connection, c *client, ps params, r provider.ChangeRequest) (*provider.Plan, error) {
	rd, err := parseRedrive(ps, r)
	if err != nil {
		return nil, err
	}
	n, ok, err := depth(cn, rd.vhost, rd.src)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, provider.WithCode(provider.Business("queue %s does not exist", rd.src), provider.CodeNotFound)
	}
	_, tok, err := depth(cn, rd.vhost, rd.dst)
	if err != nil {
		return nil, err
	}
	if !tok {
		return nil, provider.WithCode(provider.Business("target queue %s does not exist", rd.dst), provider.CodeNotFound)
	}
	ref := strings.TrimSuffix(c.base, "/") + "/vhost/" + url.PathEscape(rd.vhost) + "/queue/" + rd.dst
	move := min(n, rd.max)
	pl := &provider.Plan{TargetRef: ref, Facts: map[string]any{"source_ready": n, "to_move": move}}
	if move == 0 {
		pl.Exact, pl.Noop = true, true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "messages", ProviderRef: ref, Detail: rd.src + " has no ready messages"}}
		return pl, nil
	}
	pl.Statements = []string{fmt.Sprintf("basic.get %s; basic.publish to %s with confirm; basic.ack (x %d)", rd.src, rd.dst, move)}
	pl.Changes = []provider.PlannedChange{{Action: "create", Type: "messages", ProviderRef: ref, Detail: fmt.Sprintf("about %d messages from %s", move, rd.src)}}
	pl.Warnings = []string{"the count can change before apply as messages arrive or expire", "consumers of the target receive these messages again; make sure they are idempotent"}
	return pl, nil
}

func applyRedrive(ctx context.Context, cn provider.Connection, _ *client, ps params, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	rd, err := parseRedrive(ps, r)
	if err != nil {
		return nil, err
	}
	if _, ok, err := depth(cn, rd.vhost, rd.dst); err != nil || !ok {
		if err == nil {
			err = provider.WithCode(provider.Business("target queue %s does not exist", rd.dst), provider.CodeNotFound)
		}
		return nil, err
	}
	conn, ch, err := dial(cn, rd.vhost)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := ch.Confirm(false); err != nil {
		return nil, provider.Transient("publisher confirms unavailable", err)
	}
	moved := 0
	for moved < rd.max {
		if ctx.Err() != nil {
			break
		}
		d, ok, err := ch.Get(rd.src, false)
		if err != nil {
			return nil, provider.Transient(fmt.Sprintf("get failed after %d messages", moved), err)
		}
		if !ok {
			break
		}
		h := amqp.Table{}
		for k, v := range d.Headers {
			h[k] = v
		}
		h[redriveHeader] = rd.src
		pub := amqp.Publishing{Headers: h, ContentType: d.ContentType, ContentEncoding: d.ContentEncoding, DeliveryMode: d.DeliveryMode, Priority: d.Priority,
			CorrelationId: d.CorrelationId, ReplyTo: d.ReplyTo, MessageId: d.MessageId, Timestamp: d.Timestamp, Type: d.Type, AppId: d.AppId, Body: d.Body}
		if pub.DeliveryMode == 0 {
			pub.DeliveryMode = amqp.Persistent
		}
		conf, err := ch.PublishWithDeferredConfirmWithContext(ctx, "", rd.dst, true, false, pub)
		if err != nil {
			_ = d.Nack(false, true)
			return nil, provider.Transient(fmt.Sprintf("publish failed after %d messages", moved), err)
		}
		acked, err := conf.WaitContext(ctx)
		if err != nil || !acked {
			_ = d.Nack(false, true)
			return nil, provider.Transient(fmt.Sprintf("broker did not confirm a publish after %d messages", moved), err)
		}
		if err := d.Ack(false); err != nil {
			return nil, provider.Transient(fmt.Sprintf("ack failed after %d messages; the last message may be delivered twice", moved), err)
		}
		moved++
	}
	return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("moved %d messages from %s to %s", moved, rd.src, rd.dst)}}, nil
}

func verifyRedrive(ctx context.Context, cn provider.Connection, _ *client, ps params, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	rd, err := parseRedrive(ps, r)
	if err != nil {
		return nil, err
	}
	n, ok, err := depth(cn, rd.vhost, rd.src)
	if err != nil {
		return nil, err
	}
	_, tok, err := depth(cn, rd.vhost, rd.dst)
	if err != nil {
		return nil, err
	}
	checks := []provider.Check{{Name: "target queue exists", Passed: tok, Detail: rd.dst}}
	src := provider.Check{Name: "source drained", Passed: ok && n == 0, Detail: fmt.Sprintf("%d ready messages in %s", n, rd.src)}
	checks = append(checks, src)
	out := provider.Verified
	switch {
	case !tok || !ok:
		out = provider.VerifyFailed
	case n > 0:
		// New dead letters may have arrived, or max_messages stopped the move: not a failure,
		// but not proof either.
		out = provider.Inconclusive
		src.Detail += " (max_messages may have stopped the move, or new dead letters arrived)"
		checks[1] = src
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
