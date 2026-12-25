package libvirt

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func hostConn(t *testing.T, addr string) provider.Connection {
	host, port, _ := strings.Cut(addr, ":")
	var pn int
	fmt.Sscan(port, &pn)
	return provider.Connection{ID: addr, Config: map[string]any{"host": host, "port": pn}}
}

func on(t *testing.T, container string, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"exec", container, "virsh"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s virsh %v: %v %s", container, args, err, out)
	}
	return string(out)
}

func statuses(items []MigrationItem) map[string]string {
	out := map[string]string{}
	for _, it := range items {
		out[it.Item] = it.Status
		if it.Error != "" {
			out[it.Item] += ": " + it.Error
		}
	}
	return out
}

// TestLiveVMMigration moves a machine (a qcow2 overlay on a base image, with a NIC) between
// two libvirt 10 hosts: backing image first, definition with the same UUID and MAC, an
// unchanged second pass, a changed disk caught by verification and recopied alone, and
// refusal to overwrite a machine the migration did not create (CAP-MIG-023).
func TestLiveVMMigration(t *testing.T) {
	a := providertest.Env(t, "AETHER_TEST_LIBVIRT", "scripts/test-targets.sh libvirt")
	b := os.Getenv("AETHER_TEST_LIBVIRT_B")
	if b == "" {
		t.Skip("AETHER_TEST_LIBVIRT_B not set (scripts/test-targets.sh libvirt)")
	}
	ctx := context.Background()
	p := New()
	src, dst := hostConn(t, a), hostConn(t, b)
	name := fmt.Sprintf("mig-vm-%d", time.Now().UnixNano()%1e6)
	cleanup := "virsh destroy " + name + "; virsh undefine " + name + "; virsh undefine taken-" + name + "; virsh vol-delete --pool default " + name + "-root.qcow2; virsh vol-delete --pool default " + name + "-base.qcow2"
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", "aeth-libvirt", "sh", "-c", cleanup).Run()
		_ = exec.Command("docker", "exec", "aeth-libvirt-b", "sh", "-c", cleanup).Run()
	})
	on(t, "aeth-libvirt", "vol-create-as", "default", name+"-base.qcow2", "64M", "--format", "qcow2")
	providertest.Cycle(t, p, src, "libvirt.create_vm", map[string]any{"name": name, "memory_mb": 64, "disk_gb": 1, "base_volume": name + "-base.qcow2", "network": "default", "start": false}, provider.Verified)

	items, err := MigratePass(ctx, src, dst, []string{name}, false)
	if err != nil {
		t.Fatal(err)
	}
	st := statuses(items)
	if st["default/"+name+"-base.qcow2"] != "copied" || st["default/"+name+"-root.qcow2"] != "copied" || st["definition"] != "copied" || items[0].Item != "default/"+name+"-base.qcow2" {
		t.Fatalf("first pass: %v", st)
	}
	srcUUID, dstUUID := on(t, "aeth-libvirt", "domuuid", name), on(t, "aeth-libvirt-b", "domuuid", name)
	if srcUUID != dstUUID || !strings.Contains(on(t, "aeth-libvirt-b", "dumpxml", name), "aetherion.dev/libvirt/1") {
		t.Fatalf("uuid %q vs %q", srcUUID, dstUUID)
	}
	// The overlay on the target still points at its base image there.
	if !strings.Contains(on(t, "aeth-libvirt-b", "vol-dumpxml", "--pool", "default", name+"-root.qcow2"), name+"-base.qcow2") {
		t.Fatal("target overlay lost its backing image")
	}
	verify := func(want string) map[string]string {
		t.Helper()
		items, err := MigratePass(ctx, src, dst, []string{name}, true)
		if err != nil {
			t.Fatal(err)
		}
		st := statuses(items)
		for k, v := range st {
			if k != "definition" && want == "match" && v != "match" {
				t.Fatalf("verify: %v", st)
			}
		}
		return st
	}
	if st := verify("match"); st["definition"] != "match" {
		t.Fatalf("definition: %v", st)
	}
	if st := statuses(must(MigratePass(ctx, src, dst, []string{name}, false))); st["default/"+name+"-root.qcow2"] != "unchanged" || st["default/"+name+"-base.qcow2"] != "unchanged" || st["definition"] != "unchanged" {
		t.Fatalf("second pass: %v", st)
	}
	// The source disk changes: verification catches it, and the next pass copies only that volume.
	on(t, "aeth-libvirt", "vol-resize", "--pool", "default", name+"-root.qcow2", "2G")
	if st := verify(""); st["default/"+name+"-root.qcow2"] != "mismatch" || st["default/"+name+"-base.qcow2"] != "match" {
		t.Fatalf("after change: %v", st)
	}
	if st := statuses(must(MigratePass(ctx, src, dst, []string{name}, false))); st["default/"+name+"-root.qcow2"] != "copied" || st["default/"+name+"-base.qcow2"] != "unchanged" {
		t.Fatalf("third pass: %v", st)
	}
	verify("match")

	// A machine with the same name that the migration did not create is never replaced.
	def := `<domain type="qemu"><name>taken-` + name + `</name><memory unit="MiB">32</memory><vcpu>1</vcpu><os><type arch="x86_64">hvm</type></os></domain>`
	for _, c := range []string{"aeth-libvirt", "aeth-libvirt-b"} {
		cmd := exec.Command("docker", "exec", "-i", c, "virsh", "define", "/dev/stdin")
		cmd.Stdin = strings.NewReader(def)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("define: %v %s", err, out)
		}
	}
	if st := statuses(must(MigratePass(ctx, src, dst, []string{"taken-" + name}, false))); !strings.Contains(st["machine"], "not created by this migration") {
		t.Fatalf("foreign target: %v", st)
	}
	if st := statuses(must(MigratePass(ctx, src, dst, []string{"no-such-vm"}, false))); !strings.Contains(st["machine"], "not found") {
		t.Fatalf("missing source: %v", st)
	}
}

func must(items []MigrationItem, err error) []MigrationItem {
	if err != nil {
		panic(err)
	}
	return items
}
