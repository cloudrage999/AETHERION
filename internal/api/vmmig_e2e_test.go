package api_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestVirtualMachineMigration moves a machine between two libvirt hosts through the API
// (CAP-MIG-023): sync and verify passes in a worker, a running source holding cutover back,
// and a two-person cutover with evidence. The source is never changed by the migration.
func TestVirtualMachineMigration(t *testing.T) {
	a, b := os.Getenv("AETHER_TEST_LIBVIRT"), os.Getenv("AETHER_TEST_LIBVIRT_B")
	if a == "" || b == "" {
		t.Skip("two libvirt hosts not configured (scripts/test-targets.sh libvirt)")
	}
	name := fmt.Sprintf("e2e-mig-%d", time.Now().UnixNano()%1e6)
	virsh := func(c string, args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", append([]string{"exec", c, "virsh"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("virsh %v: %v %s", args, err, out)
		}
		return string(out)
	}
	cleanup := "virsh destroy " + name + "; virsh undefine " + name + "; virsh vol-delete --pool default " + name + "-root.qcow2; virsh vol-delete --pool default " + name + "-base.qcow2"
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", "aeth-libvirt", "sh", "-c", cleanup).Run()
		_ = exec.Command("docker", "exec", "aeth-libvirt-b", "sh", "-c", cleanup).Run()
	})
	virsh("aeth-libvirt", "vol-create-as", "default", name+"-base.qcow2", "64M", "--format", "qcow2")
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	host := func(n, addr string) string {
		h, p, _ := strings.Cut(addr, ":")
		var pn int
		fmt.Sscan(p, &pn)
		id := m(e.do("POST", o+"/connections", tok, map[string]any{"name": n, "provider": "libvirt", "discover": true, "config": map[string]any{"host": h, "port": pn}}, 201)["connection"])["id"].(string)
		e.drive(func() bool {
			return m(e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"])["status"] == "connected"
		})
		return id
	}
	src, dst := host("kvm-old", a), host("kvm-new", b)
	e.do("POST", o+"/members", tok, map[string]any{"email": "vm-appr@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("vm-appr@example.test", "long-enough-password")
	c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": src, "operation": "libvirt.create_vm",
		"params": map[string]any{"name": name, "memory_mb": 64, "disk_gb": 1, "base_volume": name + "-base.qcow2", "network": "default", "start": false}}, 201)
	if got := e.waitTerminal(tok, org, c["id"].(string)); got["status"] == "awaiting_approval" {
		e.do("POST", o+"/changes/"+c["id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
		if got = e.waitTerminal(tok, org, c["id"].(string)); got["status"] != "succeeded" {
			t.Fatalf("create: %v", got)
		}
	} else if got["status"] != "succeeded" {
		t.Fatalf("create: %v", got)
	}

	base := map[string]any{"name": "move " + name, "source_connection_id": src, "target_connection_id": dst, "repositories": []string{name}}
	e.do("POST", o+"/vm-migrations", tok, merge(base, map[string]any{"repositories": []string{}}), 400)
	e.do("POST", o+"/vm-migrations", tok, merge(base, map[string]any{"repositories": []string{"Bad_Name"}}), 400)
	e.do("POST", o+"/vm-migrations", tok, merge(base, map[string]any{"target_connection_id": src}), 400)
	mig := e.do("POST", o+"/vm-migrations", tok, base, 201)
	if mig["kind"] != "vm" {
		t.Fatalf("kind: %v", mig)
	}
	path := o + "/vm-migrations/" + mig["id"].(string)
	e.do("GET", o+"/git-migrations/"+mig["id"].(string), tok, nil, 404)
	wait := func(st string) map[string]any {
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", path, tok, nil, 200)
			s := cur["status"].(string)
			return s == st || s == "failed"
		})
		if cur["status"] != st {
			t.Fatalf("want %s: %v", st, cur)
		}
		return cur
	}
	e.do("POST", path+"/sync", tok, nil, 202)
	if sr := m(wait("synced")["sync_result"]); m(sr["counts"])["copied"] != float64(3) || sr["ok"] != true || sr["bytes_copied"].(float64) <= 0 {
		t.Fatalf("sync: %v", sr)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("verified")["verification"]); m(v["counts"])["match"] != float64(3) {
		t.Fatalf("verify: %v", v)
	}
	// The source is started: verification refuses and cutover waits.
	virsh("aeth-libvirt", "start", name)
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("synced")["verification"]); m(v["counts"])["source_running"] != float64(1) {
		t.Fatalf("verify with a running source: %v", v)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "move"}, 409)
	virsh("aeth-libvirt", "destroy", name)
	e.do("POST", path+"/sync", tok, nil, 202)
	wait("synced")
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "retire the old host"}, 200)
	e.do("POST", path+"/cutover/decision", tok, map[string]any{"approve": true}, 403)
	done := e.do("POST", path+"/cutover/decision", appr, map[string]any{"approve": true, "note": "start it on the new host"}, 200)
	if done["status"] != "cut_over" || done["evidence_id"] == nil {
		t.Fatalf("cutover: %v", done)
	}
	if !strings.Contains(virsh("aeth-libvirt-b", "list", "--all", "--name"), name) || !strings.Contains(virsh("aeth-libvirt", "list", "--all", "--name"), name) {
		t.Fatal("machine missing on the target, or removed from the source")
	}
}
