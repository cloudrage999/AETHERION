package k6

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// TestBench runs the API workload against a local server at a fixed rate (CAP-NEX-031).
func TestBench(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Server", "shop/1.2")
		if hits.Add(1)%10 == 0 {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	p := New()
	cn := provider.Connection{Config: map[string]any{"base_url": srv.URL, "allow_http": true, "max_rps": 100}, Secret: "tok"}
	if _, err := p.Bench(context.Background(), cn, bench.Request{Workload: "http_get", DurationS: 1}); err == nil {
		t.Fatal("a closed loop could exceed max_rps")
	}
	if _, err := p.Bench(context.Background(), cn, bench.Request{Workload: "http_get", DurationS: 1, RatePerS: 500}); err == nil {
		t.Fatal("rate above max_rps")
	}
	res, err := p.Bench(context.Background(), cn, bench.Request{Workload: "http_get", DurationS: 1, Concurrency: 4, RatePerS: 50, Params: map[string]any{"path": "/health"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Operations < 40 || res.Operations > 60 || res.Errors == 0 || res.ErrorRate > 0.2 || res.Conditions.TargetVersion != "shop/1.2" || res.ErrorSamples[0] != "status 503, want 200" {
		t.Fatalf("%+v", res)
	}
}
