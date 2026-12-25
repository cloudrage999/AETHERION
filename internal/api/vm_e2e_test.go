package api_test

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestVirtualMachineLifecycle provisions a virtual machine through the change pipeline on a
// live libvirt host (CAP-INF-003): policy and approval, apply in the worker, independent
// verification, discovery into the inventory, power changes, and deletion.
func TestVirtualMachineLifecycle(t *testing.T) {
	addr := os.Getenv("AETHER_TEST_LIBVIRT")
	if addr == "" {
		t.Skip("AETHER_TEST_LIBVIRT not set (scripts/test-targets.sh libvirt)")
	}
	host, port, _ := strings.Cut(addr, ":")
	var pn int
	fmt.Sscan(port, &pn)
	name := fmt.Sprintf("e2e-vm-%d", time.Now().UnixNano()%1e6)
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", "aeth-libvirt", "sh", "-c", "virsh destroy "+name+"; virsh undefine "+name+"; virsh vol-delete --pool default "+name+"-root.qcow2").Run()
	})
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-vm@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-vm@example.test", "long-enough-password")
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "kvm-1", "provider": "libvirt", "discover": true,
		"config": map[string]any{"host": host, "port": pn}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"])["status"] == "connected"
	})
	change := func(op string, params map[string]any) map[string]any {
		t.Helper()
		c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": conn, "operation": op, "params": params}, 201)
		got := e.waitTerminal(tok, org, c["id"].(string))
		if got["status"] == "awaiting_approval" {
			e.do("POST", o+"/changes/"+c["id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
			got = e.waitTerminal(tok, org, c["id"].(string))
		}
		if got["status"] != "succeeded" {
			t.Fatalf("%s: %v", op, got)
		}
		return got
	}
	change("libvirt.create_vm", map[string]any{"name": name, "memory_mb": 64, "disk_gb": 1, "network": "default"})
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	var vm map[string]any
	e.drive(func() bool {
		for _, it := range e.do("GET", o+"/entities?type=libvirt.domain", tok, nil, 200)["items"].([]any) {
			if m(it)["name"] == name {
				vm = m(it)
				return true
			}
		}
		return false
	})
	t.Logf("inventory: %v", vm)
	change("libvirt.set_power", map[string]any{"name": name, "state": "off"})
	change("libvirt.set_power", map[string]any{"name": name, "state": "running"})
	deleted := change("libvirt.delete_vm", map[string]any{"name": name})
	t.Logf("delete: risk %v, approvals %v", deleted["risk"], deleted["approvals"])
	if out, _ := exec.Command("docker", "exec", "aeth-libvirt", "virsh", "list", "--all", "--name").CombinedOutput(); strings.Contains(string(out), name) {
		t.Fatal("domain still defined")
	}
}
