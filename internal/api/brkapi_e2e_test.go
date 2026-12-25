package api_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestProviderAPIAcquisition acquires a resource through a provider's API (CAP-BRK-008): a
// provider_api offering names an NFS connection and its create_dir operation; a developer's
// request is approved by someone else, becomes a change that goes through the change pipeline
// on a real NFS-Ganesha server, and is fulfilled only when that change succeeds and verifies.
func TestProviderAPIAcquisition(t *testing.T) {
	host := os.Getenv("AETHER_TEST_NFS")
	if host == "" {
		t.Skip("AETHER_TEST_NFS not set (scripts/test-targets.sh nfs)")
	}
	run := fmt.Sprintf("brk%d", time.Now().UnixNano()%1e6)
	t.Cleanup(func() { _ = exec.Command("docker", "exec", "aeth-nfs", "rm", "-rf", "/export/data/"+run).Run() })
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	b := o + "/brokerage"
	m := func(v any) map[string]any { return v.(map[string]any) }
	member := func(email, role string) string {
		e.do("POST", o+"/members", tok, map[string]any{"email": email, "display_name": role, "role": role, "password": "long-enough-password"}, 201)
		return e.login(email, "long-enough-password")
	}
	dev := member("dev-api@example.test", "developer")
	appr := member("appr-api@example.test", "approver")
	nfs := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "nfs-1", "provider": "nfs", "discover": true,
		"config": map[string]any{"host": host, "export": "/export/data"}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+nfs, tok, nil, 200)["connection"])["status"] == "connected"
	})

	offering := func(prov map[string]any, want int) map[string]any {
		return e.do("PUT", b+"/offerings", tok, map[string]any{"name": "Team share", "provider_name": "Storage team NFS", "category": "storage",
			"source": "provider_api", "unit": "month", "price": 4, "provision": prov}, want)
	}
	offering(map[string]any{"connection_id": nfs, "operation": "nfs.remove_dir"}, 400)                                                                            // destructive
	offering(map[string]any{"connection_id": nfs, "operation": "nfs.no_such"}, 400)                                                                               // unknown
	offering(map[string]any{"connection_id": nfs, "operation": "nfs.create_dir", "request_params": []string{"owner"}}, 400)                                       // not a parameter
	offering(map[string]any{"connection_id": nfs, "operation": "nfs.create_dir", "params": map[string]any{"path": "x"}, "request_params": []string{"path"}}, 400) // fixed and requested
	off := offering(map[string]any{"connection_id": nfs, "operation": "nfs.create_dir", "params": map[string]any{"mode": "2770", "gid": 3000},
		"request_params": []string{"path"}}, 200)
	if m(off["provision"])["operation"] != "nfs.create_dir" {
		t.Fatalf("offering: %v", off)
	}
	oid := off["id"].(string)
	e.do("POST", b+"/requests", dev, map[string]any{"offering_id": oid, "justification": "payments team"}, 400)                                                               // path missing
	e.do("POST", b+"/requests", dev, map[string]any{"offering_id": oid, "justification": "payments team", "params": map[string]any{"path": run + "/a", "mode": "0777"}}, 400) // not requestable
	req := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": oid, "justification": "payments team", "params": map[string]any{"path": run + "/payments"}}, 201)
	if req["method"] != "provider_api" || req["status"] != "submitted" || req["automatic"] != true || !strings.Contains(req["what_happens"].(string), "provider's API") {
		t.Fatalf("request: %v", req)
	}
	rp := b + "/requests/" + req["id"].(string)
	e.do("POST", rp+"/approve", dev, map[string]any{}, 403) // the requester
	got := e.do("POST", rp+"/approve", appr, map[string]any{"note": "ok"}, 200)
	if got["status"] != "provisioning" || got["change_id"] == nil {
		t.Fatalf("after approval: %v", got)
	}
	e.do("POST", rp+"/cancel", dev, map[string]any{"reason": "x"}, 409)
	ch := e.waitTerminal(dev, "acme", got["change_id"].(string))
	if ch["status"] == "awaiting_approval" {
		e.do("POST", o+"/changes/"+got["change_id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
		ch = e.waitTerminal(dev, "acme", got["change_id"].(string))
	}
	if ch["status"] != "succeeded" || ch["requested_by"] == nil {
		t.Fatalf("change: %v", ch)
	}
	var done map[string]any
	e.drive(func() bool { done = e.do("GET", rp, dev, nil, 200); return done["status"] == "fulfilled" })
	if !strings.Contains(done["external_reference"].(string), run+"/payments") || !strings.Contains(done["evidence"].(string), "verified") {
		t.Fatalf("fulfilled: %v", done)
	}
	out, err := exec.Command("docker", "exec", "aeth-nfs", "stat", "-c", "%a %g", "/export/data/"+run+"/payments").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "2770 3000" {
		t.Fatalf("server: %s %v", out, err)
	}

	// The same directory with other permissions now exists: the plan refuses, the change does
	// not succeed and the request fails without claiming anything.
	e.do("PUT", b+"/offerings", tok, map[string]any{"name": "Team share", "provider_name": "Storage team NFS", "category": "storage", "source": "provider_api",
		"unit": "month", "price": 4, "provision": map[string]any{"connection_id": nfs, "operation": "nfs.create_dir", "params": map[string]any{"mode": "0700"}, "request_params": []string{"path"}}}, 200)
	again := e.do("POST", b+"/requests", dev, map[string]any{"offering_id": oid, "justification": "again", "params": map[string]any{"path": run + "/payments"}}, 201)
	ap := b + "/requests/" + again["id"].(string)
	e.do("POST", ap+"/approve", appr, map[string]any{}, 200)
	var failed map[string]any
	e.drive(func() bool { failed = e.do("GET", ap, dev, nil, 200); return failed["status"] == "failed" })
	if failed["external_reference"] != "" || !strings.Contains(failed["what_happens"].(string), "did not succeed") {
		t.Fatalf("failed: %v", failed)
	}
}
