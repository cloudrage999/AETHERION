// Package tracing is AETHERION's own OpenTelemetry trace exporter (OTLP/HTTP JSON). It has no
// dependency on the OpenTelemetry SDK: spans carry W3C trace context (traceparent), are
// batched in memory and posted to any OTLP receiver (the Collector, Jaeger, Tempo, ...).
// When no endpoint is configured every call is a cheap no-op.
package tracing

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Span kinds (OTLP enum values).
const (
	KindInternal = 1
	KindServer   = 2
	KindClient   = 3
)

// Config configures the exporter.
type Config struct {
	Endpoint    string            // OTLP/HTTP base URL, e.g. http://collector:4318
	Headers     map[string]string // e.g. an authorization header for a SaaS backend
	ServiceName string
	Version     string
	Attributes  map[string]string // extra resource attributes
	SampleRatio float64           // 0..1 for root spans; children follow the parent
	FlushEvery  time.Duration
	BatchSize   int
}

// Tracer creates spans and exports them.
type Tracer struct {
	cfg     Config
	queue   chan *Span
	client  *http.Client
	dropped atomic.Int64
	sent    atomic.Int64
	failed  atomic.Int64
	done    chan struct{}
	stopped chan struct{}
	stop    sync.Once
}

// Noop is a tracer that records nothing.
var Noop = &Tracer{}

// New validates cfg and starts the background exporter. An empty endpoint returns Noop.
func New(cfg Config) (*Tracer, error) {
	if cfg.Endpoint == "" {
		return Noop, nil
	}
	u, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("otlp endpoint must be an http(s) URL without credentials")
	}
	cfg.Endpoint = u.String()
	if cfg.ServiceName == "" {
		cfg.ServiceName = "aetherd"
	}
	if cfg.SampleRatio <= 0 || cfg.SampleRatio > 1 {
		cfg.SampleRatio = 1
	}
	if cfg.FlushEvery <= 0 {
		cfg.FlushEvery = 2 * time.Second
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 256
	}
	t := &Tracer{cfg: cfg, queue: make(chan *Span, 4096), done: make(chan struct{}), stopped: make(chan struct{}),
		client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}}
	go t.loop()
	return t, nil
}

// Enabled reports whether spans are exported.
func (t *Tracer) Enabled() bool { return t != nil && t.queue != nil }

// Stats returns exported, failed and dropped span counts.
func (t *Tracer) Stats() (sent, failed, dropped int64) {
	return t.sent.Load(), t.failed.Load(), t.dropped.Load()
}

// SpanContext identifies a span.
type SpanContext struct {
	TraceID [16]byte
	SpanID  [8]byte
	Sampled bool
}

// Valid reports non-zero ids.
func (s SpanContext) Valid() bool { return s.TraceID != [16]byte{} && s.SpanID != [8]byte{} }

// Traceparent renders the W3C header.
func (s SpanContext) Traceparent() string {
	f := "00"
	if s.Sampled {
		f = "01"
	}
	return "00-" + hex.EncodeToString(s.TraceID[:]) + "-" + hex.EncodeToString(s.SpanID[:]) + "-" + f
}

var tpRe = regexp.MustCompile(`^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

// ParseTraceparent parses a W3C traceparent header; ok is false for absent or invalid ones.
func ParseTraceparent(h string) (SpanContext, bool) {
	m := tpRe.FindStringSubmatch(strings.TrimSpace(h))
	if m == nil || m[1] == "ff" {
		return SpanContext{}, false
	}
	var sc SpanContext
	_, _ = hex.Decode(sc.TraceID[:], []byte(m[2]))
	_, _ = hex.Decode(sc.SpanID[:], []byte(m[3]))
	flags, _ := strconv.ParseUint(m[4], 16, 8)
	sc.Sampled = flags&1 == 1
	return sc, sc.Valid()
}

// Span is one timed operation.
type Span struct {
	t      *Tracer
	SC     SpanContext
	Parent [8]byte
	Name   string
	Kind   int
	Start  time.Time
	end    time.Time
	mu     sync.Mutex
	attrs  map[string]any
	status int // 0 unset, 1 ok, 2 error
	msg    string
	ended  atomic.Bool
}

type ctxKey struct{}

// FromContext returns the active span, or nil.
func FromContext(ctx context.Context) *Span { s, _ := ctx.Value(ctxKey{}).(*Span); return s }

// Start begins a span as a child of the span in ctx (or of remote, when valid).
func (t *Tracer) Start(ctx context.Context, name string, kind int, remote ...SpanContext) (context.Context, *Span) {
	if !t.Enabled() {
		return ctx, nil
	}
	s := &Span{t: t, Name: name, Kind: kind, Start: time.Now(), attrs: map[string]any{}}
	parent := SpanContext{}
	if p := FromContext(ctx); p != nil {
		parent = p.SC
	} else if len(remote) > 0 && remote[0].Valid() {
		parent = remote[0]
	}
	if parent.Valid() {
		s.SC.TraceID, s.Parent, s.SC.Sampled = parent.TraceID, parent.SpanID, parent.Sampled
	} else {
		_, _ = rand.Read(s.SC.TraceID[:])
		s.SC.Sampled = float64(binary.BigEndian.Uint64(s.SC.TraceID[8:])>>11)/float64(1<<53) < t.cfg.SampleRatio
	}
	_, _ = rand.Read(s.SC.SpanID[:])
	return context.WithValue(ctx, ctxKey{}, s), s
}

// SetAttr records an attribute (string, bool, int, int64 or float64). Safe on a nil span.
func (s *Span) SetAttr(k string, v any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.attrs[k] = v
	s.mu.Unlock()
}

// Fail marks the span as an error. Safe on a nil span.
func (s *Span) Fail(msg string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.status, s.msg = 2, msg
	s.mu.Unlock()
}

// End finishes the span and queues it for export. Safe on a nil span; idempotent.
func (s *Span) End() {
	if s == nil || !s.ended.CompareAndSwap(false, true) {
		return
	}
	s.end = time.Now()
	if !s.SC.Sampled {
		return
	}
	select {
	case s.t.queue <- s:
	default:
		s.t.dropped.Add(1)
	}
}

func (t *Tracer) loop() {
	defer close(t.stopped)
	tick := time.NewTicker(t.cfg.FlushEvery)
	defer tick.Stop()
	var batch []*Span
	for {
		select {
		case s := <-t.queue:
			batch = append(batch, s)
			if len(batch) >= t.cfg.BatchSize {
				t.export(batch)
				batch = nil
			}
		case <-tick.C:
			if len(batch) > 0 {
				t.export(batch)
				batch = nil
			}
		case <-t.done:
			for {
				select {
				case s := <-t.queue:
					batch = append(batch, s)
				default:
					if len(batch) > 0 {
						t.export(batch)
					}
					return
				}
			}
		}
	}
}

// Shutdown flushes queued spans and stops the exporter.
func (t *Tracer) Shutdown() {
	if !t.Enabled() {
		return
	}
	t.stop.Do(func() { close(t.done) })
	select {
	case <-t.stopped:
	case <-time.After(10 * time.Second):
	}
}

func kv(k string, v any) map[string]any {
	var val map[string]any
	switch x := v.(type) {
	case bool:
		val = map[string]any{"boolValue": x}
	case int:
		val = map[string]any{"intValue": strconv.Itoa(x)}
	case int64:
		val = map[string]any{"intValue": strconv.FormatInt(x, 10)}
	case float64:
		val = map[string]any{"doubleValue": x}
	default:
		val = map[string]any{"stringValue": fmt.Sprint(x)}
	}
	return map[string]any{"key": k, "value": val}
}

// Payload renders spans as an OTLP/JSON ExportTraceServiceRequest.
func (t *Tracer) Payload(spans []*Span) []byte {
	res := []any{kv("service.name", t.cfg.ServiceName), kv("telemetry.sdk.name", "aetherion"), kv("telemetry.sdk.language", "go")}
	if t.cfg.Version != "" {
		res = append(res, kv("service.version", t.cfg.Version))
	}
	for k, v := range t.cfg.Attributes {
		res = append(res, kv(k, v))
	}
	out := make([]any, 0, len(spans))
	for _, s := range spans {
		s.mu.Lock()
		attrs := make([]any, 0, len(s.attrs))
		for k, v := range s.attrs {
			attrs = append(attrs, kv(k, v))
		}
		sp := map[string]any{"traceId": hex.EncodeToString(s.SC.TraceID[:]), "spanId": hex.EncodeToString(s.SC.SpanID[:]),
			"name": s.Name, "kind": s.Kind, "startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10),
			"endTimeUnixNano": strconv.FormatInt(s.end.UnixNano(), 10), "attributes": attrs}
		if s.Parent != [8]byte{} {
			sp["parentSpanId"] = hex.EncodeToString(s.Parent[:])
		}
		if s.status != 0 {
			sp["status"] = map[string]any{"code": s.status, "message": s.msg}
		}
		s.mu.Unlock()
		out = append(out, sp)
	}
	b, _ := json.Marshal(map[string]any{"resourceSpans": []any{map[string]any{"resource": map[string]any{"attributes": res},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "aetherion"}, "spans": out}}}}})
	return b
}

func (t *Tracer) export(spans []*Span) {
	body := t.Payload(spans)
	for attempt := 0; attempt < 3; attempt++ {
		req, _ := http.NewRequest("POST", t.cfg.Endpoint+"/v1/traces", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range t.cfg.Headers {
			req.Header.Set(k, v)
		}
		resp, err := t.client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			if resp.StatusCode < 300 {
				t.sent.Add(int64(len(spans)))
				return
			}
			if resp.StatusCode < 500 && resp.StatusCode != 429 {
				break // the receiver rejected the payload; retrying will not help
			}
		}
		time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
	}
	t.failed.Add(int64(len(spans)))
}

// Middleware starts a server span per request, honouring an inbound traceparent, and
// returns the trace id in the Traceparent response header. Route templates (not raw paths)
// name spans, so ids in URLs do not explode span cardinality.
func (t *Tracer) Middleware(next http.Handler) http.Handler {
	if !t.Enabled() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		remote, _ := ParseTraceparent(r.Header.Get("traceparent"))
		ctx, s := t.Start(r.Context(), r.Method, KindServer, remote)
		w.Header().Set("Traceparent", s.SC.Traceparent())
		sw := &status{ResponseWriter: w, code: 200}
		r2 := r.WithContext(ctx)
		defer func() {
			route := r2.Pattern
			if route == "" {
				route = "unmatched"
			} else if _, after, ok := strings.Cut(route, " "); ok {
				route = after
			}
			s.Name = r.Method + " " + route
			s.SetAttr("http.request.method", r.Method)
			s.SetAttr("http.route", route)
			s.SetAttr("http.response.status_code", sw.code)
			if sw.code >= 500 {
				s.Fail(http.StatusText(sw.code))
			}
			s.End()
		}()
		next.ServeHTTP(sw, r2)
	})
}

type status struct {
	http.ResponseWriter
	code int
}

func (s *status) WriteHeader(c int)           { s.code = c; s.ResponseWriter.WriteHeader(c) }
func (s *status) Unwrap() http.ResponseWriter { return s.ResponseWriter }
func (s *status) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (s *status) Write(b []byte) (int, error) { return s.ResponseWriter.Write(b) }

// FromEnv builds a tracer from AETHER_OTLP_ENDPOINT, AETHER_OTLP_HEADERS ("k=v,k2=v2") and
// AETHER_OTEL_SAMPLE_RATIO. Without an endpoint it returns Noop.
func FromEnv(getenv func(string) string, service, version string, attrs map[string]string) (*Tracer, error) {
	h := map[string]string{}
	for _, kvp := range strings.Split(getenv("AETHER_OTLP_HEADERS"), ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kvp), "="); ok && k != "" {
			h[k] = v
		}
	}
	ratio := 1.0
	if s := getenv("AETHER_OTEL_SAMPLE_RATIO"); s != "" {
		r, err := strconv.ParseFloat(s, 64)
		if err != nil || r <= 0 || r > 1 {
			return nil, fmt.Errorf("AETHER_OTEL_SAMPLE_RATIO must be in (0,1]")
		}
		ratio = r
	}
	if n := getenv("AETHER_OTEL_SERVICE_NAME"); n != "" {
		service = n
	}
	return New(Config{Endpoint: getenv("AETHER_OTLP_ENDPOINT"), Headers: h, ServiceName: service, Version: version, Attributes: attrs, SampleRatio: ratio})
}
