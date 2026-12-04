package api_test

// Compliance end to end (CAP-SEC-010/011/020/026/027): live control checks, signed anchors,
// an export verified offline (and detected when tampered), assessments with evidence that
// raise and resolve control alerts and detect regressions, framework coverage, legal hold,
// and retention that prunes behind an anchor while the chain keeps verifying.

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/auditexport"
)

func TestCompliance(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	status := func(results []any, id string) string {
		for _, r := range results {
			if m(r)["control"] == id {
				return m(r)["status"].(string)
			}
		}
		t.Fatalf("control %s missing", id)
		return ""
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "dev-long-password"}, 201)
	dtok := e.login("dev@example.test", "dev-long-password")

	// ---- posture and definitions (SEC-020/027) ----
	p := e.do("GET", o+"/compliance/posture", tok, nil, 200)
	res := list(p["results"])
	if len(res) != 20 || status(res, "AUD-1") != "pass" || status(res, "AUD-2") != "fail" || status(res, "RET-1") != "fail" || status(res, "CHG-1") != "not_applicable" {
		t.Fatalf("posture: %v", p["summary"])
	}
	defs := e.do("GET", o+"/compliance/controls", tok, nil, 200)
	if len(list(defs["controls"])) != 20 || len(list(defs["frameworks"])) != 7 {
		t.Fatalf("definitions: %d controls", len(list(defs["controls"])))
	}
	e.do("GET", o+"/compliance/posture", dtok, nil, 403)
	e.do("POST", o+"/audit/anchors", dtok, map[string]any{}, 403)

	// ---- anchors (SEC-010) ----
	a1 := m(e.do("POST", o+"/audit/anchors", tok, map[string]any{"published_ref": "TICKET-42"}, 201)["anchor"])
	if a1["signature"] == "" || m(a1["statement"])["format"] != "aetherion.audit-anchor.v1" {
		t.Fatalf("anchor: %v", a1)
	}
	va := e.do("GET", o+"/audit/anchors/verify", tok, nil, 200)
	if va["valid"] != true || m(list(va["anchors"])[0])["status"] != "ok" {
		t.Fatalf("anchor verify: %v", va)
	}

	// ---- export verified offline ----
	export := func() []byte {
		req, _ := http.NewRequest("GET", e.ts.URL+o+"/audit/export", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("export: %v %v", err, resp.Status)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return b
	}
	data := export()
	vr, err := auditexport.Verify(bytes.NewReader(data), nil)
	if err != nil || !vr.Valid || vr.Entries < 5 || vr.FirstSeq != 1 {
		t.Fatalf("export verify: %+v %v", vr, err)
	}
	tampered := bytes.Replace(data, []byte(`"action":"audit.anchored"`), []byte(`"action":"audit.anchorez"`), 1)
	if bytes.Equal(tampered, data) {
		t.Fatal("expected the anchor entry in the export")
	}
	if vr, _ := auditexport.Verify(bytes.NewReader(tampered), nil); vr.Valid {
		t.Fatal("tampered export must not verify")
	}

	// ---- assessments with evidence and control alerts (SEC-026/020) ----
	as1 := m(e.do("POST", o+"/compliance/assessments", tok, nil, 201)["assessment"])
	if as1["evidence_id"] == nil || m(as1["summary"])["fail"].(float64) < 1 {
		t.Fatalf("assessment: %v", as1["summary"])
	}
	firing := func(fp string) bool {
		for _, a := range list(e.do("GET", o+"/alerts?status=firing", tok, nil, 200)["items"]) {
			if m(a)["fingerprint"] == fp {
				return true
			}
		}
		return false
	}
	if !firing("compliance:RET-1") || firing("compliance:AUD-2") {
		t.Fatal("RET-1 should alert; AUD-2 passes now that an anchor exists")
	}
	e.do("PUT", o+"/compliance/retention", tok, map[string]any{"audit_days": 30, "evidence_days": 30}, 400)
	e.do("PUT", o+"/compliance/retention", tok, map[string]any{"audit_days": 365, "evidence_days": 30, "legal_hold": true}, 400)
	e.do("PUT", o+"/compliance/retention", tok, map[string]any{"audit_days": 365, "evidence_days": 30, "legal_hold": true, "hold_reason": "litigation 7"}, 200)
	e.do("POST", o+"/compliance/retention/apply", tok, nil, 409)
	e.do("PUT", o+"/compliance/retention", tok, map[string]any{"audit_days": 365, "evidence_days": 30}, 200)
	as2 := m(e.do("POST", o+"/compliance/assessments", tok, nil, 201)["assessment"])
	if status(list(as2["results"]), "RET-1") != "pass" || firing("compliance:RET-1") {
		t.Fatalf("RET-1 should pass and its alert resolve: %v", as2["summary"])
	}
	// A regression: a long-lived token makes IAM-2 fail after it passed.
	st := m(e.do("GET", o+"/settings", tok, nil, 200)["settings"])
	st["max_token_ttl_days"] = 365
	e.do("PUT", o+"/settings", tok, st, 200)
	e.do("POST", o+"/tokens", tok, map[string]any{"name": "ci", "scopes": []string{"read"}, "ttl_days": 200}, 201)
	as3 := m(e.do("POST", o+"/compliance/assessments", tok, nil, 201)["assessment"])
	regs := as3["regressions"]
	if regs == nil || len(list(regs)) != 1 || list(regs)[0] != "IAM-2" {
		t.Fatalf("regressions: %v", regs)
	}
	if n := len(list(e.do("GET", o+"/compliance/assessments", tok, nil, 200)["items"])); n != 3 {
		t.Fatalf("assessments listed: %d", n)
	}

	// ---- framework coverage (SEC-027) ----
	fr := e.do("GET", o+"/compliance/frameworks", tok, nil, 200)
	if fr["source"] != "assessment" {
		t.Fatalf("framework source: %v", fr["source"])
	}
	var iso map[string]any
	for _, f := range list(fr["frameworks"]) {
		if m(f)["id"] == "iso27001" {
			iso = m(f)
		}
	}
	clause := map[string]string{}
	for _, c := range list(iso["clauses"]) {
		clause[m(c)["clause"].(string)] = m(c)["status"].(string)
	}
	if clause["A.8.15"] != "pass" || clause["A.5.17"] != "fail" || iso["note"] == "" {
		t.Fatalf("iso coverage: %v", clause)
	}

	// ---- retention prunes behind an anchor and the chain still verifies (SEC-011) ----
	a2 := m(e.do("POST", o+"/audit/anchors", tok, map[string]any{}, 201)["anchor"])
	e.do("POST", o+"/projects", tok, map[string]any{"slug": "later", "name": "Later"}, 201) // more history after the anchor
	orgID := mustOrgID(e, tok, "acme")
	rr, err := e.srv.Compliance.ApplyRetention(e.ctx, orgID, e.srv.Cfg.CellID, "user:test", time.Now().Add(400*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rr.AuditCheckpointSeq != int64(a2["seq"].(float64)) || rr.AuditPruned != rr.AuditCheckpointSeq || rr.EvidenceReferenced < 3 {
		t.Fatalf("retention: %+v", rr)
	}
	v := e.do("GET", o+"/audit/verify", tok, nil, 200)
	if v["valid"] != true || v["pruned_through_seq"].(float64) != a2["seq"].(float64) {
		t.Fatalf("chain after pruning: %v", v)
	}
	va = e.do("GET", o+"/audit/anchors/verify", tok, nil, 200)
	byID := map[string]string{}
	for _, c := range list(va["anchors"]) {
		byID[m(c)["anchor_id"].(string)] = m(c)["status"].(string)
	}
	if va["valid"] != true || byID[a2["id"].(string)] != "ok" || byID[a1["id"].(string)] != "pruned" {
		t.Fatalf("anchors after pruning: %v", va)
	}
	data = export()
	if vr, err := auditexport.Verify(bytes.NewReader(data), nil); err != nil || !vr.Valid || vr.FirstSeq != rr.AuditCheckpointSeq+1 {
		t.Fatalf("export after pruning: %+v %v", vr, err)
	}
	if rs := m(e.do("GET", o+"/compliance/retention", tok, nil, 200)["settings"]); rs["last_applied_at"] == nil {
		t.Fatalf("retention settings: %v", rs)
	}
}
