package k6

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	for _, c := range []map[string]any{{"base_url": "http://x"}, {"base_url": "ftp://x"}, {"base_url": "https://u:p@x"}, {"base_url": "https://x", "max_rps": 5000}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	c, _ := parseConfig(map[string]any{"base_url": "https://svc.example", "max_rps": 10, "max_duration_s": 30})
	for _, params := range []map[string]any{{"rate": 11, "duration_s": 5}, {"rate": 5, "duration_s": 31}, {"rate": 5, "duration_s": 5, "method": "POST"},
		{"rate": 5, "duration_s": 5, "path": "/../admin"}, {"rate": 5, "duration_s": 5, "path": "https://other.example/"}} {
		if _, err := parseTest(c, params); err == nil {
			t.Errorf("%v accepted", params)
		}
	}
}

func TestLiveK6(t *testing.T) {
	p := New()
	if _, err := exec.LookPath(p.Binary); err != nil {
		t.Skip("SKIPPED: k6 binary not installed (AETHER_K6_BIN)")
	}
	var hits, authed atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") == "Bearer svc-token" {
			authed.Add(1)
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(405)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/slow") {
			time.Sleep(60 * time.Millisecond)
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	conn := provider.Connection{ID: "k6", Config: map[string]any{"base_url": srv.URL, "allow_http": true, "max_rps": 40, "max_duration_s": 10}, Secret: "svc-token"}
	if err := p.Health(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	if _, n := providertest.Discover(t, p, conn); n["k6.target"] != 1 {
		t.Fatalf("discovered %v", n)
	}
	providertest.Refused(t, p, conn, "k6.load_test", map[string]any{"rate": 41, "duration_s": 2})

	params := map[string]any{"path": "/api/items?page=1", "rate": 20, "duration_s": 3, "p95_ms": 200}
	pl := providertest.Plan(t, p, conn, "k6.load_test", params)
	if pl.Facts["total_requests"] != 60 {
		t.Fatalf("plan: %+v", pl.Facts)
	}
	before := hits.Load()
	req := provider.ChangeRequest{Operation: "k6.load_test", Params: params}
	ar, err := p.Apply(context.Background(), conn, req)
	if err != nil {
		t.Fatal(err)
	}
	if vr, err := p.Verify(context.Background(), conn, req); err != nil || vr.Outcome != provider.Verified {
		t.Fatalf("verify: %+v %v", vr, err)
	}
	sent := hits.Load() - before
	if sent < 50 || sent > 75 || authed.Load() < sent-1 || !strings.Contains(strings.Join(ar.Output, " "), "all thresholds passed") {
		t.Fatalf("sent %d (authed %d): %v", sent, authed.Load(), ar.Output)
	}

	// A slow endpoint crosses the latency threshold and the test fails with the measured values.
	_, err = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "k6.load_test", Params: map[string]any{"path": "/slow", "rate": 10, "duration_s": 2, "p95_ms": 20}})
	if err == nil || !strings.Contains(err.Error(), "http_req_duration") || !strings.Contains(err.Error(), "p95") {
		t.Fatalf("slow endpoint: %v", err)
	}
	// Wrong expected status fails the checks threshold.
	_, err = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "k6.load_test", Params: map[string]any{"rate": 5, "duration_s": 1, "expected_status": 204}})
	if err == nil || !strings.Contains(err.Error(), "checks") {
		t.Fatalf("status check: %v", err)
	}
}
