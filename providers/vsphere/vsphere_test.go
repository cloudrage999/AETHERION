package vsphere

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestVCSim drives every operation against vcsim, VMware's vCenter simulator from govmomi, over
// real HTTPS with its own certificate pinned as ca_cert. vcsim is VMware's model of the API,
// not a real vCenter.
func TestVCSim(t *testing.T) {
	m := simulator.VPX()
	m.Cluster = 1
	defer m.Remove()
	if err := m.Create(); err != nil {
		t.Fatal(err)
	}
	m.Service.TLS = new(tls.Config)
	s := m.Service.NewServer()
	defer s.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	user := simulator.DefaultLogin.Username()
	pass, _ := simulator.DefaultLogin.Password()
	u := *s.URL
	u.User = nil
	cn := provider.Connection{ID: "vc", Config: map[string]any{"url": "https://" + u.Host, "user": user, "ca_cert": ca, "tls_server_name": "127.0.0.1"}, Secret: pass}
	ctx := context.Background()
	p := New()
	p.Poll = 50 * time.Millisecond
	providertest.Describe(t, p)
	if err := p.Health(ctx, cn); err != nil {
		t.Fatal(err)
	}
	untrusted := provider.Connection{ID: "vc", Config: map[string]any{"url": "https://" + u.Host, "user": user}, Secret: pass}
	if err := p.Health(ctx, untrusted); err == nil {
		t.Fatal("a certificate that is not trusted was accepted")
	}

	// A template to clone from, made from a stopped machine.
	k, err := connect(ctx, cn)
	if err != nil {
		t.Fatal(err)
	}
	tm, err := k.vm(ctx, "DC0_H0_VM1")
	if err != nil || tm == nil {
		t.Fatal(err)
	}
	vmo := object.NewVirtualMachine(k.c, tm.Self)
	if task, err := vmo.PowerOff(ctx); err == nil {
		_ = task.Wait(ctx)
	}
	if err := vmo.MarkAsTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	// VMware Tools run on one machine only, so graceful shutdown works there and is refused elsewhere.
	web, _ := k.vm(ctx, "DC0_H0_VM0")
	m.Map().Get(web.Self).(*simulator.VirtualMachine).Guest.ToolsRunningStatus = string(types.VirtualMachineToolsRunningStatusGuestToolsRunning)
	k.close()
	providertest.Refused(t, p, cn, "vsphere.set_power", map[string]any{"vm": "DC0_C0_RP0_VM0", "state": "stopped"})

	bad := cn
	bad.Secret = "wrong"
	if err := p.Health(ctx, bad); err != nil && !strings.Contains(err.Error(), "refused") {
		t.Logf("vcsim login with a wrong password: %v", err)
	}

	providertest.Refused(t, p, cn, "vsphere.set_power", map[string]any{"vm": "no-such-vm", "state": "stopped"})
	providertest.Refused(t, p, cn, "vsphere.set_power", map[string]any{"vm": "DC0_H0_VM1", "state": "running"}) // template
	limited := provider.Connection{ID: "vc", Config: map[string]any{"url": cn.Config["url"], "user": user, "ca_cert": ca, "tls_server_name": "127.0.0.1", "vm_prefix": "prod-"}, Secret: pass}
	providertest.Refused(t, p, limited, "vsphere.set_power", map[string]any{"vm": "DC0_H0_VM0", "state": "stopped"})

	pl, _ := providertest.Cycle(t, p, cn, "vsphere.set_power", map[string]any{"vm": "DC0_H0_VM0", "state": "stopped"}, provider.Verified)
	if pl.Facts["previous_power"] != "running" || len(pl.Warnings) != 1 {
		t.Fatalf("plan %+v", pl)
	}
	if pl := providertest.Plan(t, p, cn, "vsphere.set_power", map[string]any{"vm": "DC0_H0_VM0", "state": "stopped"}); !pl.Noop {
		t.Fatal("stopped machine is not a noop")
	}
	providertest.Cycle(t, p, cn, "vsphere.set_power", map[string]any{"vm": "DC0_H0_VM0", "state": "running"}, provider.Verified)
	providertest.Cycle(t, p, cn, "vsphere.set_power", map[string]any{"vm": "DC0_C0_RP0_VM0", "state": "stopped", "graceful": false}, provider.Verified)

	providertest.Refused(t, p, cn, "vsphere.create_snapshot", map[string]any{"vm": "DC0_C0_RP0_VM0", "name": "mem", "memory": true}) // stopped
	providertest.Cycle(t, p, cn, "vsphere.create_snapshot", map[string]any{"vm": "DC0_H0_VM0", "name": "before-patch", "description": "AETHERION"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "vsphere.create_snapshot", map[string]any{"vm": "DC0_H0_VM0", "name": "before-patch"}); !pl.Noop {
		t.Fatal("existing snapshot is not a noop")
	}
	providertest.Cycle(t, p, cn, "vsphere.delete_snapshot", map[string]any{"vm": "DC0_H0_VM0", "name": "before-patch"}, provider.Verified)

	providertest.Refused(t, p, cn, "vsphere.clone_template", map[string]any{"template": "DC0_H0_VM0", "name": "web-2"}) // not a template
	providertest.Cycle(t, p, cn, "vsphere.clone_template", map[string]any{"template": "DC0_H0_VM1", "name": "web-2"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "vsphere.clone_template", map[string]any{"template": "DC0_H0_VM1", "name": "web-2"}); !pl.Noop {
		t.Fatal("existing clone is not a noop")
	}

	_, n := providertest.Discover(t, p, cn)
	if n["vsphere.vcenter"] != 1 || n["vsphere.datacenter"] != 1 || n["vsphere.cluster"] != 1 || n["vsphere.host"] < 2 || n["vsphere.datastore"] < 1 || n["vsphere.template"] != 1 || n["vsphere.vm"] < 3 {
		t.Fatalf("discovery %v", n)
	}
}
