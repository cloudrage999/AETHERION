package api_test

// End-to-end tests of the first vertical slice against a real PostgreSQL:
// UI/API → authn → authz → policy → durable workflow → provider → isolated execution →
// verification → evidence → resource graph update → audit.
//
// Requires AETHER_TEST_DATABASE_URL (a disposable database: it is wiped) and
// AETHER_TEST_TARGET_DSN_* for the discovery target (defaults to localhost postgres/postgres).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/internal/platform/db/dbtest"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/api"
	"github.com/aetherion/aetherion/internal/app"
	"github.com/aetherion/aetherion/internal/platform/config"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/worker"
	"github.com/aetherion/aetherion/pkg/plugin"
)

const (
	adminEmail = "admin@example.test"
	adminPass  = "correct-horse-battery-staple"
	workerTok  = "test-worker-token-0123456789abcdef0123456789"
)

type env struct {
	t   *testing.T
	srv *api.Server
	ts  *httptest.Server
	w   *worker.Worker
	ctx context.Context
}

func setup(t *testing.T) *env { t.Helper(); return setupCell(t, "cell-test", "acme") }

// setupCell starts an independent installation (its own database) as the named cell.
func setupCell(t *testing.T, cell, org string) *env {
	t.Helper()
	name := "api"
	if cell != "cell-test" {
		name = "api_" + cell // a database of its own, so several cells run side by side
	}
	url := dbtest.Fresh(t, name)
	ctx := context.Background()
	d, err := db.Open(ctx, url, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Listen: ":0", DatabaseURL: url, CellID: cell, CellRegion: "test", BlobDir: t.TempDir(), WebDir: t.TempDir(),
		LogLevel: "error", SessionTTL: time.Hour, BootstrapEmail: adminEmail, BootstrapPass: adminPass, BootstrapOrg: org,
		WorkerToken: workerTok, MasterKey: bytes.Repeat([]byte{7}, 32), RateLimitPerMin: 100000,
		ProviderPlugins: os.Getenv("AETHER_TEST_PROVIDER_PLUGINS"), SecretPlugins: os.Getenv("AETHER_TEST_SECRET_PLUGINS")}
	var logw io.Writer = io.Discard
	if os.Getenv("AETHER_TEST_LOG") != "" {
		logw = os.Stderr
	}
	log := slog.New(slog.NewTextHandler(logw, nil))
	srv, err := app.Build(cfg, d, log)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Bootstrap(ctx, srv); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); d.Close() })
	wreg := providers.Default()
	if specs, err := plugin.ParseSpecs(os.Getenv("AETHER_TEST_PROVIDER_PLUGINS")); err != nil {
		t.Fatal(err)
	} else if ps, err := wreg.LoadPlugins(ctx, specs); err != nil {
		t.Fatal(err)
	} else {
		for _, p := range ps {
			t.Cleanup(p.Host.Close)
		}
	}
	w := worker.New(worker.Config{ControlPlane: ts.URL, Token: workerTok, ID: "test-worker", Pools: []string{"discovery", "changes", "backups", "migrations", "data", "extensions", "transfers", "delivery", "builds"}, Concurrency: 1}, wreg, log)
	return &env{t: t, srv: srv, ts: ts, w: w, ctx: ctx}
}

func (e *env) do(method, path, token string, body any, wantStatus int) map[string]any {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if wantStatus != 0 && resp.StatusCode != wantStatus {
		e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, wantStatus, data)
	}
	out := map[string]any{}
	_ = json.Unmarshal(data, &out)
	return out
}

func (e *env) login(email, pass string) string {
	r := e.do("POST", "/api/v1/auth/login", "", map[string]any{"email": email, "password": pass}, 200)
	return r["token"].(string)
}

// drive runs worker cycles and outbox delivery until cond is true.
func (e *env) drive(cond func() bool) {
	e.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := e.w.Once(e.ctx); err != nil {
			e.t.Fatalf("worker: %v", err)
		}
		_, _ = e.srv.Dispatcher.DeliverBatch(e.ctx, 100)
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatal("condition not reached before deadline")
}

func (e *env) changeStatus(tok, org, id string) string {
	return e.do("GET", "/api/v1/orgs/"+org+"/changes/"+id, tok, nil, 200)["status"].(string)
}

func (e *env) waitTerminal(tok, org, id string) map[string]any {
	terminal := map[string]bool{"succeeded": true, "verification_failed": true, "inconclusive": true, "failed": true, "policy_denied": true, "rejected": true, "cancelled": true, "awaiting_approval": true, "partially_applied": true}
	e.drive(func() bool { return terminal[e.changeStatus(tok, org, id)] })
	return e.do("GET", "/api/v1/orgs/"+org+"/changes/"+id, tok, nil, 200)
}

func targetDSN() (host, user, pass, dbname string) {
	g := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	return g("AETHER_TEST_TARGET_HOST", "localhost"), g("AETHER_TEST_TARGET_USER", "postgres"), g("AETHER_TEST_TARGET_PASSWORD", "postgres"), g("AETHER_TEST_TARGET_DB", "aether_e2e_target")
}

// prepareTarget creates a small target database with tables, a foreign key and a view.
func prepareTarget(t *testing.T) {
	host, user, pass, name := targetDSN()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/postgres?sslmode=disable", user, pass, host))
	if err != nil {
		t.Skipf("target postgres unavailable: %v", err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, name))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, `CREATE SCHEMA shop;
		CREATE TABLE shop.customers(id bigint primary key, email text not null);
		CREATE TABLE shop.orders(id bigint primary key, customer_id bigint references shop.customers(id), total numeric);
		CREATE VIEW shop.order_totals AS SELECT customer_id, sum(total) FROM shop.orders GROUP BY 1;
		INSERT INTO shop.customers SELECT g, 'c'||g||'@x' FROM generate_series(1,100) g;
		ANALYZE;`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestVerticalSlice(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"

	// Health, readiness and metrics are served without authentication; every response carries a request ID.
	e.do("GET", "/healthz", "", nil, 200)
	e.do("GET", "/readyz", "", nil, 200)
	mr, merr := http.Get(e.ts.URL + "/metrics")
	if merr != nil {
		t.Fatal(merr)
	}
	mb, _ := io.ReadAll(mr.Body)
	mr.Body.Close()
	if !strings.Contains(string(mb), "aether_") || mr.Header.Get("X-Request-Id") == "" {
		t.Fatalf("metrics endpoint must expose aether_* series and a request id")
	}

	// Unauthenticated access is rejected everywhere.
	e.do("GET", "/api/v1/orgs/acme/entities", "", nil, 401)
	e.do("GET", "/api/v1/orgs/acme/entities", "aes_forged", nil, 401)

	// Connect PostgreSQL with a secret reference; plaintext never stored in config.
	host, user, pass, dbname := targetDSN()
	e.do("POST", "/api/v1/orgs/acme/connections", tok, map[string]any{"name": "bad", "provider": "postgresql",
		"config": map[string]any{"host": host, "user": user, "password": "x"}}, 400)
	ref := e.do("POST", "/api/v1/orgs/acme/secrets", tok, map[string]any{"name": "pg-target", "value": pass}, 201)["ref"].(string)
	cr := e.do("POST", "/api/v1/orgs/acme/connections", tok, map[string]any{"name": "target-db", "provider": "postgresql", "discover": true,
		"secret_ref": ref, "config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)
	connID := cr["connection"].(map[string]any)["id"].(string)
	if _, leaked := cr["connection"].(map[string]any)["secret_ref"]; leaked {
		t.Fatal("secret_ref must not be returned to clients")
	}
	connStatus := func() string {
		return e.do("GET", "/api/v1/orgs/acme/connections/"+connID, tok, nil, 200)["connection"].(map[string]any)["status"].(string)
	}
	e.drive(func() bool { return connStatus() == "connected" })

	ents := e.do("GET", "/api/v1/orgs/acme/entities?limit=500&connection_id="+connID, tok, nil, 200)
	total1 := int(ents["total"].(float64))
	var ordersID, customersID string
	for _, it := range ents["items"].([]any) {
		m := it.(map[string]any)
		switch m["name"] {
		case "shop.orders":
			ordersID = m["id"].(string)
		case "shop.customers":
			customersID = m["id"].(string)
		}
	}
	if total1 < 6 || ordersID == "" || customersID == "" {
		t.Fatalf("discovery incomplete: total=%d", total1)
	}

	// Discovery is idempotent: a second run creates nothing new.
	e.do("POST", "/api/v1/orgs/acme/connections/"+connID+"/discover", tok, nil, 202)
	before := lastAuditSeq(e, tok)
	e.drive(func() bool { return lastAuditSeqAction(e, tok, "discovery.completed") > before })
	ents2 := e.do("GET", "/api/v1/orgs/acme/entities?limit=500&connection_id="+connID, tok, nil, 200)
	if int(ents2["total"].(float64)) != total1 {
		t.Fatalf("re-discovery changed entity count %d -> %v", total1, ents2["total"])
	}
	au := e.do("GET", "/api/v1/orgs/acme/audit?action=discovery.completed&limit=1", tok, nil, 200)["items"].([]any)[0].(map[string]any)
	stats := au["payload"].(map[string]any)["stats"].(map[string]any)
	if stats["entities_created"].(float64) != 0 || stats["relationships_created"].(float64) != 0 {
		t.Fatalf("second discovery must not create duplicates: %v", stats)
	}

	// NEXUS: the FK makes orders depend on customers; impact of customers includes orders and the view (via orders).
	imp := e.do("GET", "/api/v1/orgs/acme/entities/"+customersID+"/impact", tok, nil, 200)
	if imp["level"] != "graph_derived" || imp["freshness"] == nil || imp["assumptions"] == nil {
		t.Fatalf("impact must carry level, freshness, assumptions: %v", imp)
	}
	names := map[string]bool{}
	for _, it := range imp["impacted"].([]any) {
		names[it.(map[string]any)["name"].(string)] = true
	}
	if !names["shop.orders"] || !names["shop.order_totals"] {
		t.Fatalf("blast radius missing dependents: %v", names)
	}

	// Remember a point in time before the change, for time-travel queries below.
	time.Sleep(10 * time.Millisecond)
	beforeChange := time.Now().UTC().Format(time.RFC3339Nano)
	time.Sleep(10 * time.Millisecond)

	// Low-risk change in development: auto-approved, executed in the worker, independently verified.
	ch := e.do("POST", "/api/v1/orgs/acme/changes", tok, map[string]any{"connection_id": connID, "operation": "postgres.create_schema",
		"params": map[string]any{"database": dbname, "schema": "analytics"}, "environment": "development"}, 201)
	final := e.waitTerminal(tok, org, ch["id"].(string))
	if final["status"] != "succeeded" {
		t.Fatalf("expected succeeded, got %v (%v)", final["status"], final["timeline"])
	}
	assertTimeline(t, final, []string{"planning", "approved", "executing", "executed", "verifying", "succeeded"})
	evID := final["evidence_id"].(string)
	evd := e.do("GET", "/api/v1/orgs/acme/evidence/"+evID, tok, nil, 200)
	if evd["integrity"].(map[string]any)["valid"] != true {
		t.Fatalf("evidence integrity: %v", evd["integrity"])
	}
	// The resource graph is refreshed after the change: the new schema appears.
	e.drive(func() bool {
		r := e.do("GET", "/api/v1/orgs/acme/entities?type=postgres.schema&q=analytics", tok, nil, 200)
		return r["total"].(float64) == 1
	})

	// TIME MACHINE: the graph as of before the change does not contain the new schema; the live graph does.
	hasAnalytics := func(g map[string]any) bool {
		for _, n := range g["nodes"].([]any) {
			m := n.(map[string]any)
			if m["type"] == "postgres.schema" && strings.Contains(m["name"].(string), "analytics") {
				return true
			}
		}
		return false
	}
	if hasAnalytics(e.do("GET", "/api/v1/orgs/acme/graph?limit=3000&as_of="+url.QueryEscape(beforeChange), tok, nil, 200)) {
		t.Fatal("graph as_of before the change must not contain the new schema")
	}
	if !hasAnalytics(e.do("GET", "/api/v1/orgs/acme/graph?limit=3000", tok, nil, 200)) {
		t.Fatal("live graph must contain the new schema")
	}
	e.do("GET", "/api/v1/orgs/acme/graph?as_of=yesterday", tok, nil, 400)
	// Entity history is recorded with temporal validity.
	sch := e.do("GET", "/api/v1/orgs/acme/entities?type=postgres.schema&q=analytics", tok, nil, 200)["items"].([]any)[0].(map[string]any)
	hist := e.do("GET", "/api/v1/orgs/acme/entities/"+sch["id"].(string)+"/history", tok, nil, 200)["items"].([]any)
	if len(hist) < 1 || hist[0].(map[string]any)["valid_from"] == nil {
		t.Fatalf("entity history missing: %v", hist)
	}

	// Policy simulation explains its decision without creating anything.
	sim := e.do("POST", "/api/v1/orgs/acme/policy/simulate", tok, map[string]any{"operation": "postgres.drop_schema", "operation_supported": true,
		"destructive": true, "risk_level": "high", "environment": "production", "plan_exact": true, "impact_count": 3}, 200)["decision"].(map[string]any)
	if sim["effect"] == "allow" || len(sim["reasons"].([]any)) == 0 {
		t.Fatalf("simulated destructive production change must not be auto-allowed and must explain itself: %v", sim)
	}

	// Production change requires approval; requester cannot self-approve (separation of duties).
	pc := e.do("POST", "/api/v1/orgs/acme/changes", tok, map[string]any{"connection_id": connID, "operation": "postgres.create_index",
		"params":      map[string]any{"database": dbname, "schema": "shop", "table": "orders", "columns": []string{"customer_id"}, "name": "orders_customer_idx"},
		"environment": "production"}, 201)
	pend := e.waitTerminal(tok, org, pc["id"].(string))
	if pend["status"] != "awaiting_approval" {
		t.Fatalf("expected awaiting_approval, got %v", pend["status"])
	}
	e.do("POST", "/api/v1/orgs/acme/changes/"+pc["id"].(string)+"/approve", tok, map[string]any{"comment": "self"}, 403)
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "approver@example.test", "display_name": "Approver", "role": "approver", "password": "another-long-password"}, 201)
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "viewer@example.test", "display_name": "Viewer", "role": "viewer", "password": "viewer-long-password"}, 201)
	atok := e.login("approver@example.test", "another-long-password")
	vtok := e.login("viewer@example.test", "viewer-long-password")
	e.do("POST", "/api/v1/orgs/acme/changes/"+pc["id"].(string)+"/approve", vtok, map[string]any{}, 403) // viewer lacks change:approve
	e.do("POST", "/api/v1/orgs/acme/changes/"+pc["id"].(string)+"/approve", atok, map[string]any{"comment": "LGTM"}, 200)
	done := e.waitTerminal(tok, org, pc["id"].(string))
	if done["status"] != "succeeded" {
		t.Fatalf("approved production change: %v %v", done["status"], done["verification"])
	}

	// Viewer is denied every mutation, and the denial is audited.
	e.do("POST", "/api/v1/orgs/acme/connections", vtok, map[string]any{"name": "x", "provider": "simulated"}, 403)
	e.do("POST", "/api/v1/orgs/acme/changes", vtok, map[string]any{"connection_id": connID, "operation": "postgres.create_schema", "params": map[string]any{}}, 403)
	e.do("GET", "/api/v1/orgs/acme/audit", vtok, nil, 403)
	if lastAuditSeqAction(e, tok, "authz.denied") == 0 {
		t.Fatal("denials must be audited")
	}

	// Destructive production change on a target unknown to the graph is denied by policy.
	dc := e.do("POST", "/api/v1/orgs/acme/changes", tok, map[string]any{"connection_id": connID, "operation": "postgres.drop_schema",
		"params": map[string]any{"database": dbname, "schema": "not_discovered_yet"}, "environment": "production"}, 201)
	_ = dc
	// (the schema does not exist → plan is a no-op; noop plans are low risk and still require production approval)
	dd := e.waitTerminal(tok, org, dc["id"].(string))
	if dd["status"] != "awaiting_approval" {
		t.Fatalf("noop production drop should await approval, got %v", dd["status"])
	}

	// Simulated provider: a target that drifts back after apply must fail verification, not succeed.
	sc := e.do("POST", "/api/v1/orgs/acme/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)
	simID := sc["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", "/api/v1/orgs/acme/connections/"+simID, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	vf := e.do("POST", "/api/v1/orgs/acme/changes", tok, map[string]any{"connection_id": simID, "operation": "simulated.scale_deployment",
		"params": map[string]any{"deployment": "checkout", "replicas": 4, "fail_verification": true}}, 201)
	vfr := e.waitTerminal(tok, org, vf["id"].(string))
	if vfr["status"] != "verification_failed" {
		t.Fatalf("drifting target must yield verification_failed, got %v", vfr["status"])
	}
	if vfr["simulated"] != true {
		t.Fatal("changes on simulated providers must be labeled simulated")
	}

	// Idempotency-Key returns the same change.
	k1 := doIdem(e, tok, simID, "idem-1")
	k2 := doIdem(e, tok, simID, "idem-1")
	if k1 != k2 {
		t.Fatalf("idempotency key produced two changes: %s %s", k1, k2)
	}

	// A change waiting for approval can be cancelled; a terminal change cannot.
	cc := e.do("POST", "/api/v1/orgs/acme/changes", tok, map[string]any{"connection_id": connID, "operation": "postgres.create_schema",
		"params": map[string]any{"database": dbname, "schema": "to_cancel"}, "environment": "production"}, 201)
	waiting := e.waitTerminal(tok, org, cc["id"].(string))
	if waiting["status"] != "awaiting_approval" {
		t.Fatalf("production change should await approval, got %v", waiting["status"])
	}
	e.do("POST", "/api/v1/orgs/acme/changes/"+cc["id"].(string)+"/cancel", tok, nil, 200)
	if st := e.do("GET", "/api/v1/orgs/acme/changes/"+cc["id"].(string), tok, nil, 200)["status"]; st != "cancelled" {
		t.Fatalf("cancelled change status = %v", st)
	}
	e.do("POST", "/api/v1/orgs/acme/changes/"+cc["id"].(string)+"/cancel", tok, nil, 409)

	// Audit chain verifies, then detects tampering.
	v := e.do("GET", "/api/v1/orgs/acme/audit/verify", tok, nil, 200)
	if v["valid"] != true {
		t.Fatalf("audit chain should be valid: %v", v)
	}
	_, err := e.srv.DB.Pool.Exec(e.ctx, `BEGIN; SET LOCAL app.audit_maintenance='on'; SET LOCAL app.system='on';
		UPDATE audit_log SET actor='user:mallory@evil' WHERE seq=3; COMMIT;`)
	if err != nil {
		t.Fatal(err)
	}
	v = e.do("GET", "/api/v1/orgs/acme/audit/verify", tok, nil, 200)
	if v["valid"] != false || v["broken_at_seq"].(float64) != 3 {
		t.Fatalf("tampering must be detected at seq 3: %v", v)
	}
	// Plain UPDATE without the maintenance switch is blocked by the append-only trigger.
	if _, err := e.srv.DB.Pool.Exec(e.ctx, `UPDATE audit_log SET actor='x'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("audit log must be append-only, got %v", err)
	}
	// Sessions are opaque and revocable: after logout the token no longer works.
	tmp := e.login(adminEmail, adminPass)
	e.do("GET", "/api/v1/me", tmp, nil, 200)
	e.do("POST", "/api/v1/auth/logout", tmp, nil, 204)
	e.do("GET", "/api/v1/me", tmp, nil, 401)
}

func doIdem(e *env, tok, connID, key string) string {
	b, _ := json.Marshal(map[string]any{"connection_id": connID, "operation": "simulated.scale_deployment", "params": map[string]any{"deployment": "search", "replicas": 2}})
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/orgs/acme/changes", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Idempotency-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return m["id"].(string)
}

func assertTimeline(t *testing.T, c map[string]any, want []string) {
	t.Helper()
	var got []string
	for _, ev := range c["timeline"].([]any) {
		got = append(got, ev.(map[string]any)["to"].(string))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("timeline %v, want %v", got, want)
	}
}

func lastAuditSeq(e *env, tok string) float64 {
	items := e.do("GET", "/api/v1/orgs/acme/audit?limit=1", tok, nil, 200)["items"].([]any)
	if len(items) == 0 {
		return 0
	}
	return items[0].(map[string]any)["seq"].(float64)
}

func lastAuditSeqAction(e *env, tok, action string) float64 {
	items := e.do("GET", "/api/v1/orgs/acme/audit?limit=1&action="+action, tok, nil, 200)["items"].([]any)
	if len(items) == 0 {
		return 0
	}
	return items[0].(map[string]any)["seq"].(float64)

}

func TestTenantIsolation(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	// A second user with their own org.
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "bob@example.test", "display_name": "Bob", "role": "viewer", "password": "bob-long-password"}, 201)
	btok := e.login("bob@example.test", "bob-long-password")
	e.do("POST", "/api/v1/orgs", btok, map[string]any{"slug": "bobco", "name": "Bob Co"}, 201)
	sc := e.do("POST", "/api/v1/orgs/bobco/connections", btok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)
	simID := sc["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", "/api/v1/orgs/bobco/connections/"+simID, btok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	bobEnt := e.do("GET", "/api/v1/orgs/bobco/entities?limit=1", btok, nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)

	// Admin of acme is not a member of bobco: org and its resources are invisible (404, not 403).
	e.do("GET", "/api/v1/orgs/bobco", tok, nil, 404)
	e.do("GET", "/api/v1/orgs/bobco/entities", tok, nil, 404)
	// Using acme's path with bobco's entity id finds nothing (RLS + tenant filters).
	e.do("GET", "/api/v1/orgs/acme/entities/"+bobEnt, tok, nil, 404)
	e.do("GET", "/api/v1/orgs/acme/connections/"+simID, tok, nil, 404)
	// RLS backs this up even for a raw query without a tenant filter.
	var n int
	err := e.srv.DB.InTenant(e.ctx, mustOrgID(e, tok, "acme"), func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT count(*) FROM entities WHERE id=$1`, bobEnt).Scan(&n)
	})
	if err != nil || n != 0 {
		t.Fatalf("RLS must hide other tenants' rows (n=%d err=%v)", n, err)
	}

	// API tokens are bound to one tenant and restricted by scope.
	tk := e.do("POST", "/api/v1/orgs/acme/tokens", tok, map[string]any{"name": "ci", "scopes": []string{"read"}}, 201)["token"].(string)
	e.do("GET", "/api/v1/orgs/acme/entities", tk, nil, 200)
	e.do("POST", "/api/v1/orgs/acme/projects", tk, map[string]any{"slug": "p1", "name": "P1"}, 403)
	e.do("GET", "/api/v1/orgs/bobco/entities", tk, nil, 404)
}

func mustOrgID(e *env, tok, slug string) string {
	return e.do("GET", "/api/v1/orgs/"+slug, tok, nil, 200)["org"].(map[string]any)["id"].(string)
}
