package prometheus

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// serveExemplars serves OpenMetrics on 127.0.0.1:19091, where the test Prometheus scrapes:
// a request counter and a latency histogram whose slow bucket carries an exemplar.
func serveExemplars(t *testing.T, traceID string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:19091")
	if err != nil {
		t.Skipf("port 19091 busy: %v", err)
	}
	start := time.Now()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(time.Since(start).Seconds()) + 1
		w.Header().Set("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
		fmt.Fprintf(w, "# TYPE checkout_requests counter\ncheckout_requests_total{service=\"checkout\"} %d\n", n*10)
		fmt.Fprintf(w, "# TYPE checkout_request_duration_seconds histogram\n")
		fmt.Fprintf(w, "checkout_request_duration_seconds_bucket{service=\"checkout\",le=\"0.1\"} %d\n", n*9)
		fmt.Fprintf(w, "checkout_request_duration_seconds_bucket{service=\"checkout\",le=\"1.0\"} %d # {trace_id=\"%s\"} 0.84 %.3f\n", n*10, traceID, float64(time.Now().UnixNano())/1e9)
		fmt.Fprintf(w, "checkout_request_duration_seconds_bucket{service=\"checkout\",le=\"+Inf\"} %d\n", n*10)
		fmt.Fprintf(w, "checkout_request_duration_seconds_sum{service=\"checkout\"} %d\ncheckout_request_duration_seconds_count{service=\"checkout\"} %d\n# EOF\n", n, n*10)
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Close() })
}

func TestLivePrometheus(t *testing.T) {
	u := providertest.Env(t, "AETHER_TEST_PROMETHEUS", "scripts/test-targets.sh prometheus")
	trace := "4bf92f3577b34da6a3ce929d0e0e4736"
	serveExemplars(t, trace)
	p := New()
	providertest.Describe(t, p)
	conn := provider.Connection{ID: "prom", Config: map[string]any{"url": u, "allow_http": true}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	var ex []Exemplar
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		ex, err = Exemplars(ctx, conn, `checkout_request_duration_seconds_bucket{service="checkout"}`, time.Now().Add(-5*time.Minute), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(ex) > 0 {
			break
		}
		time.Sleep(time.Second)
	}
	if len(ex) == 0 || ex[0].TraceID != trace || ex[0].Value != 0.84 || ex[0].Series["le"] != "1.0" {
		t.Fatalf("exemplars: %+v", ex)
	}
	time.Sleep(3 * time.Second)
	series, err := QueryRange(ctx, conn, `sum by (service) (rate(checkout_requests_total[5s]))`, time.Now().Add(-time.Minute), time.Now(), time.Second)
	if err != nil || len(series) != 1 || series[0].Labels["service"] != "checkout" || len(series[0].Points) == 0 {
		t.Fatalf("range: %+v %v", series, err)
	}
	if _, err := QueryRange(ctx, conn, `rate(x[`, time.Now().Add(-time.Minute), time.Now(), time.Second); err == nil {
		t.Fatal("bad PromQL accepted")
	}
	if _, err := QueryRange(ctx, conn, `up`, time.Now().Add(-48*time.Hour), time.Now(), time.Minute); err == nil {
		t.Fatal("unbounded range accepted")
	}
	_, n := providertest.Discover(t, p, conn)
	if n["prometheus.job"] != 1 || n["prometheus.target"] != 1 || n["prometheus.rule_group"] != 1 {
		t.Fatalf("discovered %v", n)
	}
	providertest.Refused(t, p, conn, "prometheus.anything", map[string]any{})
}
