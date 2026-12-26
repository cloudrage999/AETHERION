package api_test

import (
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/mo"
)

// TestHybridFleet is the fleet view and fleet actions end to end (CAP-INF-005) on a private
// cloud: vCenter as vcsim, VMware's simulator from govmomi, over HTTPS. Discovery fills the
// fleet; a stop over a selector becomes a change on the machine's own connection, applied in a
// worker and verified, and the machine really stops. The public cloud mappings are checked
// against each provider's discovered entity shape in internal/hybrid.
func TestHybridFleet(t *testing.T) {
	m := simulator.VPX()
	defer m.Remove()
	if err := m.Create(); err != nil {
		t.Fatal(err)
	}
	m.Service.TLS = new(tls.Config)
	vc := m.Service.NewServer()
	defer vc.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: vc.Certificate().Raw}))
	pass, _ := simulator.DefaultLogin.Password()

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	mm := func(v any) map[string]any { return v.(map[string]any) }
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "vcsim", "value": pass}, 201)["ref"].(string)
	vsph := mm(e.do("POST", o+"/connections", tok, map[string]any{"name": "dc-private", "provider": "vsphere", "secret_ref": ref,
		"config": map[string]any{"url": "https://" + vc.URL.Host, "user": simulator.DefaultLogin.Username(), "ca_cert": ca, "tls_server_name": "127.0.0.1"}}, 201)["connection"])["id"].(string)
	conns := []string{vsph}
	discover := func() {
		for _, c := range conns {
			before := lastAuditSeq(e, tok)
			e.do("POST", o+"/connections/"+c+"/discover", tok, nil, 0)
			e.drive(func() bool { return lastAuditSeqAction(e, tok, "discovery.completed") > before })
		}
	}
	discover()

	fleet := e.do("GET", o+"/hybrid/machines", tok, nil, 200)
	sum := mm(fleet["summary"])
	if mm(sum["provider"])["vsphere"] == nil || mm(sum["cloud"])["private"] == nil {
		t.Fatalf("fleet: %v", sum)
	}
	running := e.do("GET", o+"/hybrid/machines?provider=vsphere&power=running", tok, nil, 200)["machines"].([]any)
	if len(running) == 0 {
		t.Fatal("no running vSphere machine discovered")
	}
	target := mm(running[0])
	if target["cloud"] != "private" || target["type"] != "vsphere.vm" {
		t.Fatalf("machine: %v", target)
	}

	// Guard rails: no selector, too broad a snapshot name, an unknown action.
	e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "stop", "selector": map[string]any{}}, 400)
	e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "reboot", "selector": map[string]any{"provider": "vsphere"}}, 400)
	e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "snapshot", "selector": map[string]any{"provider": "vsphere"}, "snapshot_name": "Bad Name"}, 400)

	sel := map[string]any{"entity_ids": []any{target["entity_id"]}}
	dry := e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "stop", "selector": sel, "environment": "development", "dry_run": true}, 200)
	dm := mm(dry["machines"].([]any)[0])
	if dm["status"] != "would_create" || dm["operation"] != "vsphere.set_power" || mm(dm["params"])["vm"] != target["name"] {
		t.Fatalf("dry run: %v", dm)
	}
	// Already running: start is a no-op without a change.
	if st := e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "start", "selector": sel, "environment": "development"}, 200); mm(st["machines"].([]any)[0])["status"] != "already" {
		t.Fatalf("start of a running machine: %v", st)
	}

	// Without VMware Tools in the guest a graceful stop is refused at planning, honestly.
	soft := e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "stop", "selector": sel, "environment": "development"}, 201)
	if got := e.waitTerminal(tok, "acme", mm(soft["machines"].([]any)[0])["change_id"].(string)); got["status"] != "failed" {
		t.Fatalf("graceful stop without tools: %v", got["status"])
	}
	res := e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "stop", "selector": sel, "environment": "development", "force": true}, 201)
	if res["changes_created"] != float64(1) {
		t.Fatalf("stop: %v", res)
	}
	approver := ""
	for _, x := range res["machines"].([]any) {
		cid := mm(x)["change_id"].(string)
		got := e.waitTerminal(tok, "acme", cid)
		if got["status"] == "awaiting_approval" {
			if approver == "" {
				e.do("POST", o+"/members", tok, map[string]any{"email": "appr-hy@example.test", "display_name": "A", "role": "admin", "password": "long-enough-password"}, 201)
				approver = e.login("appr-hy@example.test", "long-enough-password")
			}
			e.do("POST", o+"/changes/"+cid+"/approve", approver, map[string]any{"comment": "fleet stop"}, 200)
			got = e.waitTerminal(tok, "acme", cid)
		}
		if got["status"] != "succeeded" {
			t.Fatalf("fleet change: %v", got)
		}
	}
	// The simulator's machine is really off, and the fleet says so after discovery.
	var vm mo.VirtualMachine
	for _, obj := range m.Map().All("VirtualMachine") {
		if v := obj.(*simulator.VirtualMachine); v.Name == target["name"] {
			vm = v.VirtualMachine
		}
	}
	if fmt.Sprint(vm.Runtime.PowerState) != "poweredOff" {
		t.Fatalf("%s is %s", target["name"], vm.Runtime.PowerState)
	}
	discover()
	after := e.do("GET", o+"/hybrid/machines?provider=vsphere&power=stopped&name_prefix="+target["name"].(string), tok, nil, 200)["machines"].([]any)
	if len(after) == 0 {
		t.Fatal("the stopped machine is not stopped in the fleet view")
	}

	// Snapshots: vSphere snapshots whole machines.
	snap := e.do("POST", o+"/hybrid/actions", tok, map[string]any{"action": "snapshot", "selector": sel, "snapshot_name": "before-patch", "environment": "development", "dry_run": true}, 200)
	if sm := mm(snap["machines"].([]any)[0]); sm["operation"] != "vsphere.create_snapshot" || mm(sm["params"])["name"] != "before-patch" {
		t.Fatalf("snapshot dry run: %v", sm)
	}
}
