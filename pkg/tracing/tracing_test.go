package tracing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTraceparent(t *testing.T) {
	sc, ok := ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok || !sc.Sampled || sc.Traceparent() != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
		t.Fatalf("%+v", sc)
	}
	for _, bad := range []string{"", "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "00-XYZ-00f067aa0ba902b7-01"} {
		if _, ok := ParseTraceparent(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := New(Config{Endpoint: "http://u:p@collector:4318"}); err == nil {
		t.Fatal("credentials in the endpoint are refused")
	}
	if tr, _ := New(Config{}); tr.Enabled() {
		t.Fatal("no endpoint is a no-op")
	}
	var s *Span
	s.SetAttr("k", 1) // nil spans are safe
	s.End()
}

func TestExportAndMiddleware(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	var auth string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []map[string]any `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		_ = json.Unmarshal(b, &req)
		mu.Lock()
		auth = r.Header.Get("Authorization")
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				got = append(got, ss.Spans...)
			}
		}
		mu.Unlock()
	}))
	defer recv.Close()
	tr, err := New(Config{Endpoint: recv.URL, Headers: map[string]string{"Authorization": "Bearer x"}, FlushEvery: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/orgs/{org}", func(w http.ResponseWriter, r *http.Request) {
		_, child := tr.Start(r.Context(), "db.query", KindClient)
		child.SetAttr("db.system", "postgresql")
		child.End()
		w.WriteHeader(500)
	})
	h := tr.Middleware(mux)
	req := httptest.NewRequest("GET", "/api/v1/orgs/acme", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.HasPrefix(rec.Header().Get("Traceparent"), "00-4bf92f3577b34da6a3ce929d0e0e4736-") {
		t.Fatalf("response traceparent %q", rec.Header().Get("Traceparent"))
	}
	tr.Shutdown()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || auth != "Bearer x" {
		t.Fatalf("exported %d spans (auth %q)", len(got), auth)
	}
	var server, client map[string]any
	for _, s := range got {
		if s["name"] == "db.query" {
			client = s
		} else {
			server = s
		}
	}
	if server["name"] != "GET /api/v1/orgs/{org}" || server["parentSpanId"] != "00f067aa0ba902b7" || server["status"].(map[string]any)["code"].(float64) != 2 {
		t.Fatalf("server span %+v", server)
	}
	if client["parentSpanId"] != server["spanId"] || client["traceId"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("client span %+v", client)
	}
}

// TestLiveJaegerExport sends spans to a real OTLP receiver (Jaeger) and reads the trace back.
func TestLiveJaegerExport(t *testing.T) {
	otlp, query := os.Getenv("AETHER_TEST_OTLP"), os.Getenv("AETHER_TEST_JAEGER")
	if otlp == "" || query == "" {
		t.Skip("set AETHER_TEST_OTLP and AETHER_TEST_JAEGER (scripts/test-targets.sh observability)")
	}
	tr, err := New(Config{Endpoint: otlp, ServiceName: "aetherd-test", Version: "test", FlushEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, root := tr.Start(context.Background(), "change.execute", KindInternal)
	root.SetAttr("aetherion.change_id", "chg_test")
	_, child := tr.Start(ctx, "provider.apply", KindClient)
	child.End()
	root.End()
	tr.Shutdown()
	if sent, failed, _ := tr.Stats(); sent != 2 || failed != 0 {
		t.Fatalf("sent %d failed %d", sent, failed)
	}
	id := hex.EncodeToString(root.SC.TraceID[:])
	for i := 0; i < 40; i++ {
		resp, err := http.Get(query + "/api/traces/" + id)
		if err == nil {
			var tr struct {
				Data []struct {
					Spans []struct {
						OperationName string `json:"operationName"`
					} `json:"spans"`
				} `json:"data"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&tr)
			resp.Body.Close()
			if len(tr.Data) == 1 && len(tr.Data[0].Spans) == 2 {
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("trace not found in Jaeger")
}

// TestCollectorOutageDoesNotBlock: a tracing backend that accepts connections and never
// answers must not slow requests down; spans beyond the bounded queue are dropped and counted
// (CAP-OBS-015).
func TestCollectorOutageDoesNotBlock(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer func() { close(release); hang.CloseClientConnections() }()
	tr, err := New(Config{Endpoint: hang.URL, FlushEvery: 10 * time.Millisecond, BatchSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	h := tr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	start := time.Now()
	for i := 0; i < 6000; i++ {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/meta", nil))
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("6000 requests took %s with a hanging collector", el)
	}
	if _, _, dropped := tr.Stats(); dropped == 0 {
		t.Fatal("overflow must be dropped and counted, not queued without bound")
	}
	if len(tr.queue) > cap(tr.queue) {
		t.Fatal("queue exceeded its bound")
	}
}
