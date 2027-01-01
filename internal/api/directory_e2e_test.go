package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/celldir"
)

// TestGlobalDirectory: a global management plane with one managed cell and one
// customer-controlled cell, each a separate installation with its own database
// (CAP-DPL-007, CAP-DPL-008). Cells report outbound with their own tokens; the plane routes
// organizations to the cell that reports them and never receives tenant data.
func TestGlobalDirectory(t *testing.T) {
	plane := setupCell(t, "global-1", "operator")
	managed := setupCell(t, "eu-managed-1", "acme")
	customer := setupCell(t, "contoso-onprem", "contoso")
	tok := plane.login(adminEmail, adminPass)
	p := "/api/v1/platform/directory/cells"

	// Only platform administrators manage the directory.
	plane.do("POST", "/api/v1/orgs/operator/members", tok, map[string]any{"email": "dev@example.test", "display_name": "D", "role": "admin", "password": "long-enough-password"}, 201)
	dev := plane.login("dev@example.test", "long-enough-password")
	plane.do("GET", p, dev, nil, 403)
	plane.do("POST", p, dev, map[string]any{"id": "x-1", "kind": "managed", "public_url": "https://x.example"}, 403)

	plane.do("POST", p, tok, map[string]any{"id": "eu-managed-1", "kind": "managed", "public_url": "http://eu.example"}, 400)
	plane.do("POST", p, tok, map[string]any{"id": "eu-managed-1", "kind": "rented", "public_url": "https://eu.example"}, 400)
	reg := func(id, kind, u string, res []string) string {
		out := plane.do("POST", p, tok, map[string]any{"id": id, "kind": kind, "region": "eu-west", "residency": res, "public_url": u}, 201)
		rt, _ := out["report_token"].(string)
		if !strings.HasPrefix(rt, "aethcell_") {
			t.Fatalf("register: %v", out)
		}
		return rt
	}
	mtok := reg("eu-managed-1", "managed", "https://eu1.aetherion.example", []string{"eu"})
	ctok := reg("contoso-onprem", "customer", "https://aether.contoso.example/", nil)
	plane.do("POST", p, tok, map[string]any{"id": "eu-managed-1", "kind": "managed", "public_url": "https://eu.example"}, 409)

	// Tokens are stored hashed: the listing and detail never show them.
	list := plane.do("GET", p, tok, nil, 200)
	raw, _ := json.Marshal(list)
	if bytes.Contains(raw, []byte(mtok)) || bytes.Contains(raw, []byte(ctok)) || bytes.Contains(raw, []byte("token_hash")) {
		t.Fatal("directory listing exposes a report token")
	}
	for _, c := range list["cells"].([]any) {
		if c.(map[string]any)["health"] != "never_reported" {
			t.Fatalf("before any report: %v", c)
		}
	}

	// Each cell reports from its own database, with the real reporter.
	report := func(e *env, cell, token string) (map[string]any, error) {
		r := &celldir.Reporter{Pool: e.srv.DB.Pool, CellID: cell, Version: "test", URL: plane.ts.URL, Token: token}
		return r.Send(context.Background())
	}
	if _, err := report(managed, "eu-managed-1", ctok); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong token must be refused: %v", err)
	}
	if out, err := report(managed, "eu-managed-1", mtok); err != nil || out["routes"] != float64(1) {
		t.Fatalf("managed report: %v %v", out, err)
	}
	if out, err := report(customer, "contoso-onprem", ctok); err != nil || out["routes"] != float64(1) {
		t.Fatalf("customer report: %v %v", out, err)
	}
	if _, err := (&celldir.Reporter{URL: "http://plane.example", Token: ctok}).Send(context.Background()); err == nil {
		t.Fatal("plain http to a non-loopback plane must be refused")
	}

	// Routing sends a browser to the organization's own cell.
	r := plane.do("GET", "/api/v1/directory/route/contoso", "", nil, 200)
	if r["cell_id"] != "contoso-onprem" || r["url"] != "https://aether.contoso.example/orgs/contoso" || r["cell_kind"] != "customer" {
		t.Fatalf("route: %v", r)
	}
	if r := plane.do("GET", "/api/v1/directory/route/acme", "", nil, 200); r["cell_id"] != "eu-managed-1" {
		t.Fatalf("route acme: %v", r)
	}
	plane.do("GET", "/api/v1/directory/route/nobody", "", nil, 404)

	// A cell cannot take over another cell's organization.
	post := func(token string, rep celldir.Report) (int, map[string]any) {
		b, _ := json.Marshal(rep)
		req, _ := http.NewRequest("POST", plane.ts.URL+"/api/v1/directory/report", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	code, out := post(ctok, celldir.Report{CellID: "contoso-onprem", Ready: true, Orgs: []string{"contoso", "acme", "contoso-lab"}, GeneratedAt: time.Now()})
	if code != 200 || out["routes"] != float64(2) || len(out["conflicts"].([]any)) != 1 {
		t.Fatalf("takeover attempt: %d %v", code, out)
	}
	if r := plane.do("GET", "/api/v1/directory/route/acme", "", nil, 200); r["cell_id"] != "eu-managed-1" {
		t.Fatalf("acme moved by another cell's report: %v", r)
	}
	// A report for another cell id with this cell's token is refused.
	if code, _ := post(ctok, celldir.Report{CellID: "eu-managed-1", Orgs: []string{"acme"}}); code != 401 {
		t.Fatalf("cross-cell report: %d", code)
	}
	if code, _ := post(ctok, celldir.Report{CellID: "contoso-onprem", Ready: true, Orgs: []string{"Bad Slug"}, GeneratedAt: time.Now()}); code != 400 {
		t.Fatalf("bad slug: %d", code)
	}
	// Organizations a healthy cell stops reporting lose their route. A degraded cell shows as
	// degraded, and what it does not report then is not taken as gone.
	post(ctok, celldir.Report{CellID: "contoso-onprem", Ready: true, Orgs: []string{"contoso"}, GeneratedAt: time.Now()})
	plane.do("GET", "/api/v1/directory/route/contoso-lab", "", nil, 404)
	post(ctok, celldir.Report{CellID: "contoso-onprem", Ready: false, GeneratedAt: time.Now()})
	plane.do("GET", "/api/v1/directory/route/contoso", "", nil, 200)
	d := plane.do("GET", p+"/contoso-onprem", tok, nil, 200)
	if c := d["cell"].(map[string]any); c["health"] != "degraded" || c["orgs"] != float64(1) || c["report_count"] != float64(4) {
		t.Fatalf("customer cell: %v", c)
	}
	if ev := d["events"].([]any); len(ev) != 1 || ev[0].(map[string]any)["action"] != "directory.cell_registered" {
		t.Fatalf("events: %v", ev)
	}

	// The stored report holds counts, never the organization list or anything tenant-owned.
	var stored string
	if err := plane.srv.DB.Pool.QueryRow(context.Background(), `SELECT last_report::text FROM directory_cells WHERE id='eu-managed-1'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "acme") || !strings.Contains(stored, `"orgs": 1`) {
		t.Fatalf("stored report: %s", stored)
	}

	// Stale after silence.
	if _, err := plane.srv.DB.Pool.Exec(context.Background(), `UPDATE directory_cells SET last_report_at = now() - interval '10 minutes' WHERE id='eu-managed-1'`); err != nil {
		t.Fatal(err)
	}
	if c := plane.do("GET", p+"/eu-managed-1", tok, nil, 200)["cell"].(map[string]any); c["health"] != "stale" {
		t.Fatalf("stale: %v", c)
	}

	// Retiring a cell drops its routes and refuses its reports.
	plane.do("POST", p+"/contoso-onprem/retire", dev, nil, 403)
	plane.do("POST", p+"/contoso-onprem/retire", tok, nil, 200)
	plane.do("POST", p+"/contoso-onprem/retire", tok, nil, 409)
	plane.do("GET", "/api/v1/directory/route/contoso", "", nil, 404)
	if _, err := report(customer, "contoso-onprem", ctok); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("retired cell report: %v", err)
	}
	plane.do("POST", "/api/v1/directory/report", "", map[string]any{"cell_id": "eu-managed-1"}, 401)
}
