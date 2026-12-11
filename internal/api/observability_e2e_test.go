package api_test

// Observability and delivery integrations end to end against real targets (CAP-INT-031/032/
// 034/035/037/039): registry:2, Grafana, Loki, Jaeger and Alertmanager as started by
// scripts/test-targets.sh observability. aetherd and the worker export their own traces over
// OTLP to Jaeger, and the test reads them back through the Jaeger provider's API.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/platform/tracing"
)

func TestLiveObservability(t *testing.T) {
	jaeger, otlp := os.Getenv("AETHER_TEST_JAEGER"), os.Getenv("AETHER_TEST_OTLP")
	grafana, am, loki, reg := os.Getenv("AETHER_TEST_GRAFANA"), os.Getenv("AETHER_TEST_ALERTMANAGER"), os.Getenv("AETHER_TEST_LOKI"), os.Getenv("AETHER_TEST_REGISTRY")
	if jaeger == "" || otlp == "" || grafana == "" || am == "" || loki == "" || reg == "" {
		t.Skip("observability targets not configured (scripts/test-targets.sh observability)")
	}
	e := setup(t)
	svc := fmt.Sprintf("aetherd-e2e-%d", time.Now().UnixNano()%1e6)
	tr, err := tracing.New(tracing.Config{Endpoint: otlp, ServiceName: svc, Version: "test", FlushEvery: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.Tracer = tr
	e.w.Cfg.Tracer = tr
	traced := httptest.NewServer(e.srv.Handler())
	defer traced.Close()
	e.ts = traced

	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	connect := func(name, prov, secret string, cfg map[string]any) string {
		body := map[string]any{"name": name, "provider": prov, "discover": true, "config": cfg}
		if secret != "" {
			body["secret_ref"] = e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-secret", "value": secret}, 201)["ref"].(string)
		}
		id := e.do("POST", o+"/connections", tok, body, 201)["connection"].(map[string]any)["id"].(string)
		e.drive(func() bool {
			c := e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"].(map[string]any)
			if c["status"] == "error" {
				t.Fatalf("%s connection: %v", name, c)
			}
			return c["status"] == "connected"
		})
		return id
	}
	entities := func(typ, conn string) []any {
		return e.do("GET", o+"/entities?type="+typ+"&connection_id="+conn, tok, nil, 200)["items"].([]any)
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-obs@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-obs@example.test", "long-enough-password")
	change := func(conn, op string, params map[string]any, want string) map[string]any {
		t.Helper()
		c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": conn, "operation": op, "params": params}, 201)
		got := e.waitTerminal(tok, org, c["id"].(string))
		if got["status"] == "awaiting_approval" {
			e.do("POST", o+"/changes/"+c["id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
			got = e.waitTerminal(tok, org, c["id"].(string))
		}
		if got["status"] != want || got["simulated"] == true {
			t.Fatalf("%s: status %v, want %s: %v", op, got["status"], want, got["verification"])
		}
		return got
	}

	// Grafana: dashboards as code through the change engine.
	g := connect("grafana", "grafana", os.Getenv("AETHER_TEST_GRAFANA_PASSWORD"), map[string]any{"url": grafana, "user": "admin", "allow_http": true})
	uid := fmt.Sprintf("e2e-%d", time.Now().UnixNano()%1e8)
	change(g, "grafana.upsert_dashboard", map[string]any{"uid": uid, "title": "E2E service", "model": map[string]any{"panels": []any{map[string]any{"type": "stat", "title": "Up"}}}}, "succeeded")
	if len(entities("grafana.instance", g)) != 1 {
		t.Fatal("grafana instance in inventory")
	}

	// Alertmanager: a silence for a deploy window, then expiry.
	a := connect("alertmanager", "alertmanager", "", map[string]any{"url": am, "allow_http": true})
	got := change(a, "alertmanager.create_silence", map[string]any{"matchers": map[string]any{"service": uid}, "duration_minutes": 15, "comment": "e2e deploy window"}, "succeeded")
	id := ""
	for _, c := range got["verification"].(map[string]any)["checks"].([]any) {
		id = strings.SplitN(c.(map[string]any)["detail"].(string), " ", 2)[0]
	}
	change(a, "alertmanager.expire_silence", map[string]any{"id": id}, "succeeded")

	// OCI registry: discovery only here (promotion is covered by the provider's live test).
	r := connect("registry", "oci_registry", "", map[string]any{"url": reg, "allow_http": true})
	if len(entities("oci.registry", r)) != 1 {
		t.Fatal("registry in inventory")
	}
	// Loki and Jaeger are read-only: connecting runs discovery.
	connect("loki", "loki", "", map[string]any{"url": loki, "allow_http": true})

	// aetherd's own traces reach Jaeger, with route templates as span names and worker jobs.
	req, _ := http.NewRequest("GET", traced.URL+"/api/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Traceparent"), "00-0af7651916cd43dd8448eb211c80319c-") {
		t.Fatalf("inbound trace context must be continued: %q", resp.Header.Get("Traceparent"))
	}
	tr.Shutdown()
	if sent, failed, dropped := tr.Stats(); sent == 0 || failed != 0 || dropped != 0 {
		t.Fatalf("sent %d failed %d dropped %d", sent, failed, dropped)
	}
	j := connect("jaeger", "jaeger", "", map[string]any{"url": jaeger, "allow_http": true})
	var ops []any
	for i := 0; i < 40; i++ {
		for _, x := range entities("jaeger.service", j) {
			ent := x.(map[string]any)
			if ent["name"] == svc {
				ops, _ = ent["attrs"].(map[string]any)["operations"].([]any)
			}
		}
		if len(ops) > 0 {
			break
		}
		time.Sleep(250 * time.Millisecond)
		e.do("POST", o+"/connections/"+j+"/discover", tok, nil, 0)
		e.drive(func() bool { return true })
	}
	want := map[string]bool{"POST /api/v1/orgs/{org}/changes": false, "GET /api/v1/me": false, "job change.apply": false}
	for _, op := range ops {
		if _, ok := want[op.(string)]; ok {
			want[op.(string)] = true
		}
	}
	for k, v := range want {
		if !v {
			t.Fatalf("span %q missing from Jaeger operations %v", k, ops)
		}
	}
	rq, _ := http.Get(jaeger + "/api/traces/0af7651916cd43dd8448eb211c80319c")
	var trace struct {
		Data []struct {
			Spans []struct {
				OperationName string `json:"operationName"`
			} `json:"spans"`
		} `json:"data"`
	}
	_ = json.NewDecoder(rq.Body).Decode(&trace)
	rq.Body.Close()
	if len(trace.Data) != 1 || trace.Data[0].Spans[0].OperationName != "GET /api/v1/me" {
		t.Fatalf("continued trace not found: %+v", trace)
	}
}
