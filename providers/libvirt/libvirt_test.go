package libvirt

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	if _, err := parseConfig(map[string]any{"host": "h", "uri": "qemu+ssh://x/system"}); err == nil {
		t.Fatal("remote URI accepted")
	}
	if _, err := parseConfig(map[string]any{"host": "h", "transport": "ssh"}); err == nil {
		t.Fatal("unsupported transport accepted")
	}
	for _, p := range []map[string]any{{"name": "Bad_Name"}, {"name": "vm1", "memory_mb": 1}, {"name": "vm1", "pool": "a b"}} {
		if _, err := parse(provider.ChangeRequest{Operation: "libvirt.create_vm", Params: p}); err == nil {
			t.Fatalf("accepted %v", p)
		}
	}
	if _, err := parse(provider.ChangeRequest{Operation: "libvirt.set_power", Params: map[string]any{"name": "vm1", "state": "paused"}}); err == nil {
		t.Fatal("unknown state accepted")
	}
	x := domainDef(params{name: "vm1", pool: "default", memMB: 64, vcpus: 1, network: "default"}, "/p/vm1-root.qcow2", "qemu")
	if !strings.Contains(x, `<aeth:volume>default/vm1-root.qcow2</aeth:volume>`) || !strings.Contains(x, `<source network="default"/>`) || !strings.Contains(x, `<domain type="qemu">`) {
		t.Fatal(x)
	}
}

func virsh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", append([]string{"exec", "aeth-libvirt", "virsh", "-c", "qemu:///system"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("virsh %v: %v %s", args, err, out)
	}
	return string(out)
}

// TestLiveLibvirt runs against libvirt 10 with QEMU (TCG): discovery, a VM created from a
// base image with a NIC, its guest CPU actually running, power off and on, refusal to touch
// a domain AETHERION did not create, and deletion with its volume.
func TestLiveLibvirt(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	addr := providertest.Env(t, "AETHER_TEST_LIBVIRT", "scripts/test-targets.sh libvirt")
	host, port, _ := strings.Cut(addr, ":")
	var pn int
	fmt.Sscan(port, &pn)
	conn := provider.Connection{ID: "libvirt", Config: map[string]any{"host": host, "port": pn}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if err := p.Health(ctx, provider.Connection{ID: "x", Config: map[string]any{"host": host, "port": 1}}); err == nil {
		t.Fatal("closed port is healthy")
	}
	name := fmt.Sprintf("aeth-vm-%d", time.Now().UnixNano()%1e6)
	virsh(t, "vol-create-as", "default", name+"-base.qcow2", "64M", "--format", "qcow2")
	t.Cleanup(func() {
		_ = exec.Command("docker", "exec", "aeth-libvirt", "sh", "-c", "virsh destroy "+name+"; virsh undefine "+name+"; virsh destroy foreign-"+name+"; virsh undefine foreign-"+name+
			"; virsh vol-delete --pool default "+name+"-root.qcow2; virsh vol-delete --pool default "+name+"-base.qcow2").Run()
	})
	// A domain someone else created: discovered, never changed.
	def := `<domain type="qemu"><name>foreign-` + name + `</name><memory unit="MiB">32</memory><vcpu>1</vcpu><os><type arch="x86_64">hvm</type></os></domain>`
	cmd := exec.Command("docker", "exec", "-i", "aeth-libvirt", "virsh", "define", "/dev/stdin")
	cmd.Stdin = strings.NewReader(def)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("define foreign: %v %s", err, out)
	}
	providertest.Refused(t, p, conn, "libvirt.delete_vm", map[string]any{"name": "foreign-" + name})
	providertest.Refused(t, p, conn, "libvirt.set_power", map[string]any{"name": "foreign-" + name, "state": "running"})
	providertest.Refused(t, p, conn, "libvirt.create_vm", map[string]any{"name": name, "pool": "no-such-pool"})
	providertest.Refused(t, p, conn, "libvirt.create_vm", map[string]any{"name": name, "network": "no-such-net"})
	providertest.Refused(t, p, conn, "libvirt.create_vm", map[string]any{"name": name, "base_volume": "no-such.qcow2"})

	create := map[string]any{"name": name, "memory_mb": 64, "vcpus": 1, "disk_gb": 1, "base_volume": name + "-base.qcow2", "network": "default"}
	pl, _ := providertest.Cycle(t, p, conn, "libvirt.create_vm", create, provider.Verified)
	if len(pl.Changes) != 2 || pl.Changes[1].Action != "create" {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "libvirt.create_vm", create); !pl.Noop {
		t.Fatal("existing VM is a noop")
	}
	// The guest CPU is really executing (CPU time grows) and the disk is an overlay on the base.
	l, _, err := open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	dom, _ := l.DomainLookupByName(name)
	_, _, _, _, t1, _ := l.DomainGetInfo(dom)
	time.Sleep(1500 * time.Millisecond)
	_, _, _, _, t2, _ := l.DomainGetInfo(dom)
	l.Disconnect()
	if t2 <= t1 {
		t.Fatalf("guest CPU time did not grow: %d -> %d", t1, t2)
	}
	if info := virsh(t, "vol-dumpxml", "--pool", "default", name+"-root.qcow2"); !strings.Contains(info, "<backingStore>") || !strings.Contains(info, name+"-base.qcow2") {
		t.Fatalf("root volume is not an overlay: %s", info)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["libvirt.host"] != 1 || n["libvirt.domain"] < 2 || n["libvirt.storage_pool"] < 1 || n["libvirt.network"] < 1 || n["libvirt.volume"] < 2 {
		t.Fatalf("discovered %v", n)
	}
	var managed, foreign, uses, nic bool
	for _, e := range obs.Entities {
		if e.Type == "libvirt.domain" && e.Name == name {
			managed = e.Attrs["managed_by_aetherion"] == true && e.ObservedState["state"] == "running"
		}
		if e.Type == "libvirt.domain" && e.Name == "foreign-"+name {
			foreign = e.Attrs["managed_by_aetherion"] == false && e.ObservedState["state"] == "shutoff"
		}
	}
	for _, r := range obs.Relationships {
		uses = uses || (r.Type == "uses" && strings.HasSuffix(r.SrcRef, "/domain/"+name) && strings.HasSuffix(r.DstRef, "/"+name+"-root.qcow2"))
		nic = nic || (r.Type == "connected_to" && strings.HasSuffix(r.SrcRef, "/domain/"+name) && strings.HasSuffix(r.DstRef, "/network/default"))
	}
	if !managed || !foreign || !uses || !nic {
		t.Fatalf("managed %v foreign %v uses %v nic %v", managed, foreign, uses, nic)
	}
	pl, _ = providertest.Cycle(t, p, conn, "libvirt.set_power", map[string]any{"name": name, "state": "off"}, provider.Verified)
	if pl.Facts["previous_state"] != "running" || len(pl.Warnings) == 0 {
		t.Fatalf("power plan: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "libvirt.set_power", map[string]any{"name": name, "state": "running"}, provider.Verified)
	pl, _ = providertest.Cycle(t, p, conn, "libvirt.delete_vm", map[string]any{"name": name}, provider.Verified)
	if len(pl.Changes) != 2 || pl.Changes[1].Type != "libvirt.volume" {
		t.Fatalf("delete plan: %+v", pl)
	}
	// The base image is not AETHERION's and survives.
	if !strings.Contains(virsh(t, "vol-list", "default"), name+"-base.qcow2") {
		t.Fatal("base volume was deleted")
	}
}
