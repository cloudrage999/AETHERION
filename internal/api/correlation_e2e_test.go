package api_test

// Correlated metrics, logs and traces end to end (CAP-OBS-002): a latency histogram scraped by a
// real Prometheus carries an exemplar pointing at a trace stored in a real Tempo, and the
// services of that trace wrote log lines with its id into a real Loki. Starting from the metric
// alone, a worker finds the trace, its spans and services, exactly the log lines that carry the
// trace id (not the neighbours), and the services' request rates over the trace's window.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
	"github.com/aetherion/aetherion/providers/tempo"
)

func TestCorrelation(t *testing.T) {
	tempoURL, otlp, lokiURL, promURL := os.Getenv("AETHER_TEST_TEMPO"), os.Getenv("AETHER_TEST_TEMPO_OTLP"), os.Getenv("AETHER_TEST_LOKI"), os.Getenv("AETHER_TEST_PROMETHEUS")
	if tempoURL == "" || otlp == "" || lokiURL == "" || promURL == "" {
		t.Skip("Tempo, Loki and Prometheus targets not configured (scripts/test-targets.sh)")
	}
	ctx := context.Background()
	rnd := func(n int) string {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	traceID, other := rnd(16), rnd(16)
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	checkout, payments := "checkout-"+sfx, "payments-"+sfx

	// Metrics: the endpoint Prometheus scrapes, with an exemplar on the slow bucket.
	l, err := net.Listen("tcp", "127.0.0.1:19091")
	if err != nil {
		t.Skipf("port 19091 busy: %v", err)
	}
	began := time.Now()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(time.Since(began).Seconds()) + 1
		w.Header().Set("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
		fmt.Fprintf(w, "# TYPE http_requests counter\nhttp_requests_total{service=\"%s\"} %d\nhttp_requests_total{service=\"%s\"} %d\n", checkout, n*10, payments, n*4)
		fmt.Fprintf(w, "# TYPE http_request_duration_seconds histogram\n")
		fmt.Fprintf(w, "http_request_duration_seconds_bucket{service=\"%s\",le=\"0.5\"} %d # {trace_id=\"%s\"} 0.12 %.3f\n", checkout, n*9, other, float64(time.Now().UnixNano())/1e9)
		fmt.Fprintf(w, "http_request_duration_seconds_bucket{service=\"%s\",le=\"5.0\"} %d # {trace_id=\"%s\"} 2.4 %.3f\n", checkout, n*10, traceID, float64(time.Now().UnixNano())/1e9)
		fmt.Fprintf(w, "http_request_duration_seconds_bucket{service=\"%s\",le=\"+Inf\"} %d\n", checkout, n*10)
		fmt.Fprintf(w, "http_request_duration_seconds_sum{service=\"%s\"} %d\nhttp_request_duration_seconds_count{service=\"%s\"} %d\n# EOF\n", checkout, n*3, checkout, n*10)
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	time.Sleep(4 * time.Second) // a few scrapes, so rates have samples

	// Traces: checkout calls payments, which fails.
	now := time.Now()
	ns := func(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }
	root, child := rnd(8), rnd(8)
	resource := func(svc string, spans ...map[string]any) map[string]any {
		return map[string]any{"resource": map[string]any{"attributes": []any{map[string]any{"key": "service.name", "value": map[string]any{"stringValue": svc}}}},
			"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "test"}, "spans": spans}}}
	}
	span := func(id, parent, name string, start time.Time, d time.Duration, errored bool) map[string]any {
		s := map[string]any{"traceId": traceID, "spanId": id, "name": name, "kind": 2, "startTimeUnixNano": ns(start), "endTimeUnixNano": ns(start.Add(d))}
		if parent != "" {
			s["parentSpanId"] = parent
		}
		if errored {
			s["status"] = map[string]any{"code": 2, "message": "card declined"}
		}
		return s
	}
	tc, _ := restclient.New(otlp, true)
	if _, err := tc.Do(ctx, "POST", "/v1/traces", map[string]any{"resourceSpans": []any{
		resource(checkout, span(root, "", "POST /checkout", now.Add(-3*time.Second), 2400*time.Millisecond, false)),
		resource(payments, span(child, root, "charge card", now.Add(-2500*time.Millisecond), 1800*time.Millisecond, true)),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	// Logs: lines with the trace id, and neighbours without it.
	lc, _ := restclient.New(lokiURL, true)
	ts := func(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }
	push := func() error {
		_, err := lc.Do(ctx, "POST", "/loki/api/v1/push", map[string]any{"streams": []any{
			map[string]any{"stream": map[string]string{"service_name": checkout}, "values": [][2]string{
				{ts(now.Add(-2900 * time.Millisecond)), "order 42 received trace_id=" + traceID},
				{ts(now.Add(-2800 * time.Millisecond)), "order 43 received trace_id=" + other}}},
			map[string]any{"stream": map[string]string{"service_name": payments}, "values": [][2]string{
				{ts(now.Add(-800 * time.Millisecond)), "charge failed: card declined trace_id=" + traceID}}},
		}}, nil)
		return err
	}
	for i := 0; push() != nil; i++ {
		if i > 60 {
			t.Fatal("loki not accepting writes")
		}
		time.Sleep(time.Second)
	}
	tconn := provider.Connection{Config: map[string]any{"url": tempoURL, "allow_http": true}}
	for i := 0; ; i++ {
		if sp, err := tempo.Trace(ctx, tconn, traceID); err == nil && len(sp) == 2 {
			break
		} else if i > 60 {
			t.Fatalf("trace not in Tempo: %v %v", sp, err)
		}
		time.Sleep(time.Second)
	}

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	connect := func(name, prov, u string) string {
		id := m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": prov, "discover": true, "config": map[string]any{"url": u, "allow_http": true}}, 201)["connection"])["id"].(string)
		e.drive(func() bool {
			return m(e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"])["status"] == "connected"
		})
		return id
	}
	tempoID, lokiID, promID := connect("traces", "tempo", tempoURL), connect("logs", "loki", lokiURL), connect("metrics", "prometheus", promURL)

	// Validation: a trace id or an exemplar query is needed, connections must be the right kind.
	e.do("POST", o+"/correlations", tok, map[string]any{"tempo_connection_id": tempoID}, 400)
	e.do("POST", o+"/correlations", tok, map[string]any{"trace_id": "xyz", "tempo_connection_id": tempoID}, 400)
	e.do("POST", o+"/correlations", tok, map[string]any{"trace_id": traceID, "tempo_connection_id": lokiID}, 400)
	e.do("POST", o+"/correlations", tok, map[string]any{"trace_id": traceID, "tempo_connection_id": tempoID, "service_label": "a b"}, 400)

	run := func(body map[string]any) map[string]any {
		c := e.do("POST", o+"/correlations", tok, body, 202)
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", o+"/correlations/"+c["id"].(string), tok, nil, 200)
			return cur["status"] != "running"
		})
		if cur["status"] != "succeeded" {
			t.Fatalf("correlation: %v", cur)
		}
		return m(cur["result"])
	}
	// From the metric: wait until Prometheus has scraped the exemplars.
	sel := fmt.Sprintf(`http_request_duration_seconds_bucket{service="%s"}`, checkout)
	var res map[string]any
	for i := 0; ; i++ {
		c := e.do("POST", o+"/correlations", tok, map[string]any{"exemplar_query": sel, "prometheus_connection_id": promID, "tempo_connection_id": tempoID,
			"loki_connection_id": lokiID, "metric_queries": []string{`sum(rate(http_requests_total{service="$service"}[5s]))`}}, 202)
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", o+"/correlations/"+c["id"].(string), tok, nil, 200)
			return cur["status"] != "running"
		})
		if cur["status"] == "succeeded" {
			res = m(cur["result"])
			break
		}
		if i > 20 || !strings.Contains(fmt.Sprint(cur["error"]), "no exemplars") {
			t.Fatalf("correlation from exemplars: %v", cur)
		}
		time.Sleep(time.Second)
	}
	// The slowest exemplar wins; the other trace is listed.
	if res["trace_id"] != traceID || !strings.Contains(fmt.Sprint(res["other_traces"]), other) {
		t.Fatalf("trace: %v, others %v", res["trace_id"], res["other_traces"])
	}
	if fmt.Sprint(res["services"]) != fmt.Sprintf("[%s %s]", checkout, payments) || res["error_spans"] != float64(1) {
		t.Fatalf("services: %v errors %v", res["services"], res["error_spans"])
	}
	spans := res["spans"].([]any)
	if len(spans) != 2 || m(spans[1])["parent_id"] != root || m(spans[0])["duration_ms"] != float64(2400) {
		t.Fatalf("spans: %v", spans)
	}
	logs := res["logs"].([]any)
	if len(logs) != 2 || m(logs[0])["service"] != checkout || !strings.Contains(m(logs[1])["text"].(string), "card declined") {
		t.Fatalf("logs: %v", logs)
	}
	for _, x := range logs {
		if strings.Contains(m(x)["text"].(string), other) {
			t.Fatal("a log line of another trace was correlated")
		}
	}
	metrics := res["metrics"].([]any)
	if len(metrics) != 2 || len(m(metrics[0])["points"].([]any)) == 0 {
		t.Fatalf("metrics: %v", metrics)
	}
	// From a trace id directly, without logs or metrics: the result says what was left out.
	res = run(map[string]any{"trace_id": strings.ToUpper(traceID), "tempo_connection_id": tempoID})
	if res["trace_id"] != traceID || !strings.Contains(fmt.Sprint(res["notes"]), "no Loki connection") {
		t.Fatalf("trace only: %v", res)
	}
	// An unknown trace fails with a reason.
	c := e.do("POST", o+"/correlations", tok, map[string]any{"trace_id": rnd(16), "tempo_connection_id": tempoID}, 202)
	var cur map[string]any
	e.drive(func() bool {
		cur = e.do("GET", o+"/correlations/"+c["id"].(string), tok, nil, 200)
		return cur["status"] != "running"
	})
	if cur["status"] != "failed" || !strings.Contains(fmt.Sprint(cur["error"]), "not found") {
		t.Fatalf("unknown trace: %v", cur)
	}
	if list := e.do("GET", o+"/correlations", tok, nil, 200)["items"].([]any); len(list) < 3 {
		t.Fatalf("list: %d", len(list))
	}
}
