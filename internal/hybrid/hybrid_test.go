package hybrid

import (
	"slices"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/providers"
)

// TestMappingMatchesProviders checks every operation and parameter the fleet mapping uses
// against the registered providers' declarations, so the table cannot drift from them.
func TestMappingMatchesProviders(t *testing.T) {
	reg := providers.Default()
	for name, k := range kinds {
		p, ok := reg.Get(name)
		if !ok {
			t.Fatalf("provider %s is not registered", name)
		}
		caps := p.Describe()
		params := func(op string) []string {
			for _, o := range caps.Operations {
				if o.Name == op {
					var out []string
					for _, ps := range o.Params {
						out = append(out, ps.Name)
					}
					return out
				}
			}
			t.Fatalf("%s does not declare %s", name, op)
			return nil
		}
		pp := params(k.powerOp)
		if !slices.Contains(pp, "state") {
			t.Fatalf("%s has no state parameter", k.powerOp)
		}
		if k.snapOp != "" && !slices.Contains(params(k.snapOp), k.snapParam) {
			t.Fatalf("%s has no %s parameter", k.snapOp, k.snapParam)
		}
	}
}

// TestMachines maps one machine per provider, in the shape each provider's discovery records,
// to fleet fields and change parameters.
func TestMachines(t *testing.T) {
	conn := "c"
	e := func(prov, typ, name, ref string, attrs, obs map[string]any) inventory.Entity {
		return inventory.Entity{ID: prov + "-1", ConnectionID: &conn, Provider: prov, Type: typ, Name: name, ProviderRef: ref, Attrs: attrs, ObservedState: obs, LastSeen: time.Now()}
	}
	cases := []struct {
		ent           inventory.Entity
		cloud, power  string
		region        string
		stopParams    map[string]any
		snapSupported bool
	}{
		{e("aws", "aws.instance", "web", "aws://123456789012/eu-west-1/instance/i-0abc", map[string]any{"id": "i-0abc"}, map[string]any{"state": "running"}),
			"public", "running", "eu-west-1", map[string]any{"region": "eu-west-1", "instance_id": "i-0abc", "state": "stopped"}, false},
		{e("azure", "azure.vm", "web-1", "azure://x", map[string]any{"resource_group": "app-rg", "location": "westeurope"}, map[string]any{"power": "deallocated"}),
			"public", "stopped", "westeurope", nil, false},
		{e("gcp", "gcp.instance", "web-1", "gcp://p/zones/europe-west1-b/instances/web-1", map[string]any{"zone": "europe-west1-b"}, map[string]any{"status": "RUNNING"}),
			"public", "running", "europe-west1-b", map[string]any{"zone": "europe-west1-b", "instance": "web-1", "state": "terminated"}, false},
		{e("proxmox", "proxmox.vm", "db", "proxmox://pve/guest/101", map[string]any{"vmid": 101, "node": "pve1"}, map[string]any{"status": "running"}),
			"private", "running", "pve1", map[string]any{"vmid": 101, "state": "stopped"}, true},
		{e("vsphere", "vsphere.vm", "app", "vsphere://vc/vm-1", map[string]any{}, map[string]any{"power": "suspended"}),
			"private", "other", "", map[string]any{"vm": "app", "state": "stopped"}, true},
		{e("openstack", "openstack.server", "api", "openstack://k/p/server/1", map[string]any{"id": "1"}, map[string]any{"status": "ACTIVE"}),
			"private", "running", "", map[string]any{"server": "api", "state": "stopped"}, true},
		{e("libvirt", "libvirt.domain", "ci", "qemu+ssh://h/domain/ci", map[string]any{}, map[string]any{"state": "running"}),
			"private", "running", "", map[string]any{"name": "ci", "state": "shutoff"}, false},
	}
	for _, c := range cases {
		m, ok := machine(c.ent)
		if !ok || m.Cloud != c.cloud || m.Power != c.power || m.Region != c.region || m.ConnectionID != "c" {
			t.Fatalf("%s: %+v", c.ent.Provider, m)
		}
		if slices.Contains(m.Actions, "snapshot") != c.snapSupported {
			t.Fatalf("%s snapshot support: %v", c.ent.Provider, m.Actions)
		}
		k := kinds[c.ent.Provider]
		p, err := k.target(c.ent)
		if err != nil {
			t.Fatalf("%s: %v", c.ent.Provider, err)
		}
		p["state"] = k.stopVal
		for key, want := range c.stopParams {
			if p[key] != want {
				t.Fatalf("%s param %s = %v, want %v", c.ent.Provider, key, p[key], want)
			}
		}
	}
	// Templates and other entity types are not machines; missing attributes are reported.
	if _, ok := machine(e("vsphere", "vsphere.template", "t", "", nil, nil)); ok {
		t.Fatal("a template is not a machine")
	}
	if _, err := kinds["azure"].target(e("azure", "azure.vm", "x", "", map[string]any{}, nil)); err == nil {
		t.Fatal("missing resource group must be reported")
	}
}
