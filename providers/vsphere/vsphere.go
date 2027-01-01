// Package vsphere is the first-party provider for VMware vSphere (CAP-INT-008) through the
// vSphere Web Services API (govmomi): discovery of datacenters, clusters, hosts, datastores,
// virtual machines and templates, power control, snapshots and clones from templates. Every
// change is a vSphere task followed to completion, and verification reads the machine back.
package vsphere

import (
	"context"
	"crypto/x509"
	"net/url"
	"strings"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "vsphere"

// Provider implements provider.Provider for vSphere.
type Provider struct {
	// Poll is the polling interval for guest shutdown (tests shorten it).
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

type conn struct {
	c   *vim25.Client
	sm  *session.Manager
	url *url.URL
}

func (k *conn) close() { _ = k.sm.Logout(context.Background()) }

func endpoint(cn provider.Connection) (*url.URL, error) {
	raw := provider.StringParam(cn.Config, "url")
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(u.Scheme == "http" && provider.BoolParam(cn.Config, "allow_http", false))) {
		return nil, provider.Permanent("url must be the vCenter or ESXi https URL, such as https://vcenter.example", err)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/sdk"
	}
	if provider.StringParam(cn.Config, "user") == "" {
		return nil, provider.Permanent("user is required (such as aetherion@vsphere.local)", nil)
	}
	return u, nil
}

func connect(ctx context.Context, cn provider.Connection) (*conn, error) {
	u, err := endpoint(cn)
	if err != nil {
		return nil, err
	}
	sc := soap.NewClient(u, false)
	tr := sc.DefaultTransport()
	tr.DialContext = netguard.DialContext
	if ca := provider.StringParam(cn.Config, "ca_cert"); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, provider.Permanent("ca_cert is not a PEM certificate", nil)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	if sn := provider.StringParam(cn.Config, "tls_server_name"); sn != "" {
		tr.TLSClientConfig.ServerName = sn
	}
	c, err := vim25.NewClient(ctx, sc)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("vSphere unreachable", err), provider.CodeUnavailable)
	}
	sm := session.NewManager(c)
	if err := sm.Login(ctx, url.UserPassword(provider.StringParam(cn.Config, "user"), cn.Secret)); err != nil {
		if strings.Contains(err.Error(), "InvalidLogin") || strings.Contains(strings.ToLower(err.Error()), "incorrect user name or password") {
			return nil, provider.WithCode(provider.Permanent("vSphere refused the user name or password", nil), provider.CodeAuth)
		}
		return nil, provider.WithCode(provider.Transient("vSphere login failed", err), provider.CodeUnavailable)
	}
	return &conn{c: c, sm: sm, url: u}, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	vm := provider.ParamSpec{Name: "vm", Type: "string", Required: true, Description: "Virtual machine name (must be unique)"}
	return provider.Capabilities{
		Name: Name, DisplayName: "VMware vSphere", Category: "virtualization", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"vcsim, VMware's vCenter simulator (govmomi v0.56.2); never run against a real vCenter or ESXi"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "https://vcenter.example"},
			{Name: "user", Type: "string", Required: true}, {Name: "ca_cert", Type: "string"}, {Name: "tls_server_name", Type: "string"},
			{Name: "vm_prefix", Type: "string", Description: "Limit changes to machines whose names start with this"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "The password of the vSphere user, stored as a secret reference. Give the user a role with only the privileges the operations need (power, snapshot management, clone from template).",
		Operations: []provider.OperationSpec{
			{Name: "vsphere.set_power", Title: "Power a machine on or off", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "running powers on; stopped shuts the guest OS down through VMware Tools (graceful, default) or powers off; suspended suspends.",
				Rollback:    "vsphere.set_power with the previous state from the plan",
				Undo:        provider.UndoBy("vsphere.set_power", "vm", "state=$fact:previous_power"),
				Params: []provider.ParamSpec{vm, {Name: "state", Type: "string", Required: true, Enum: []string{"running", "stopped", "suspended"}},
					{Name: "graceful", Type: "bool", Default: true}, {Name: "timeout_s", Type: "int", Default: 300}}},
			{Name: "vsphere.create_snapshot", Title: "Snapshot a machine", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Takes a named snapshot, optionally with memory or a quiesced file system.", Rollback: "vsphere.delete_snapshot",
				Undo: provider.UndoBy("vsphere.delete_snapshot", "vm", "name"),
				Params: []provider.ParamSpec{vm, {Name: "name", Type: "string", Required: true}, {Name: "description", Type: "string"},
					{Name: "memory", Type: "bool", Default: false}, {Name: "quiesce", Type: "bool", Default: false}}},
			{Name: "vsphere.delete_snapshot", Title: "Delete a snapshot", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes one named snapshot and consolidates its disks; children are kept.", Rollback: "none: a deleted snapshot cannot be recreated",
				Params: []provider.ParamSpec{vm, {Name: "name", Type: "string", Required: true}}},
			{Name: "vsphere.clone_template", Title: "Create a machine from a template", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Clones a template into a new, powered-off machine in the template's folder and its host's resource pool. An existing machine with the name is a no-op.",
				Rollback:    "delete the clone in vSphere",
				Params: []provider.ParamSpec{{Name: "template", Type: "string", Required: true}, {Name: "name", Type: "string", Required: true},
					{Name: "datastore", Type: "string", Description: "Datastore name; the template's by default"}}},
		},
		Limitations: []string{"Tested against vcsim, VMware's vCenter simulator, not a real vCenter or ESXi host.",
			"Machines are never deleted; vMotion, reconfiguration, networks, content libraries, tags and permissions are not managed.",
			"Discovery reads every datacenter; very large inventories (over about 20,000 objects) are not paged."},
		CatalogIDs: []string{"CAP-INT-008"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := endpoint(provider.Connection{Config: m})
	return err
}

// Health signs in and reads the service version.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	k, err := connect(ctx, cn)
	if err != nil {
		return err
	}
	k.close()
	return nil
}

var vmProps = []string{"name", "runtime.powerState", "runtime.host", "config.template", "config.hardware.numCPU", "config.hardware.memoryMB",
	"config.guestFullName", "guest.toolsRunningStatus", "snapshot", "parent", "resourcePool", "datastore"}

func (k *conn) vms(ctx context.Context) ([]mo.VirtualMachine, error) {
	m := view.NewManager(k.c)
	v, err := m.CreateContainerView(ctx, k.c.ServiceContent.RootFolder, []string{"VirtualMachine"}, true)
	if err != nil {
		return nil, err
	}
	defer v.Destroy(context.Background())
	var out []mo.VirtualMachine
	err = v.Retrieve(ctx, []string{"VirtualMachine"}, vmProps, &out)
	return out, err
}

func (k *conn) vm(ctx context.Context, name string) (*mo.VirtualMachine, error) {
	all, err := k.vms(ctx)
	if err != nil {
		return nil, err
	}
	var hit *mo.VirtualMachine
	for i := range all {
		if all[i].Name == name {
			if hit != nil {
				return nil, provider.WithCode(provider.Business("more than one machine is named %s; rename one first", name), provider.CodeConflict)
			}
			hit = &all[i]
		}
	}
	return hit, nil
}

func power(vm *mo.VirtualMachine) string {
	switch vm.Runtime.PowerState {
	case types.VirtualMachinePowerStatePoweredOn:
		return "running"
	case types.VirtualMachinePowerStateSuspended:
		return "suspended"
	}
	return "stopped"
}

func isTemplate(vm *mo.VirtualMachine) bool { return vm.Config != nil && vm.Config.Template }

// snapshots flattens the snapshot tree.
func snapshots(vm *mo.VirtualMachine) []types.VirtualMachineSnapshotTree {
	var out []types.VirtualMachineSnapshotTree
	var walk func([]types.VirtualMachineSnapshotTree)
	walk = func(ts []types.VirtualMachineSnapshotTree) {
		for _, t := range ts {
			out = append(out, t)
			walk(t.ChildSnapshotList)
		}
	}
	if vm.Snapshot != nil {
		walk(vm.Snapshot.RootSnapshotList)
	}
	return out
}

// Discover reads the inventory.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	k, err := connect(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer k.close()
	about := k.c.ServiceContent.About
	root := "vsphere://" + k.url.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	ref := func(r types.ManagedObjectReference) string { return root + "/" + r.Type + "/" + r.Value }
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "vsphere.vcenter", Name: k.url.Host, ProviderRef: root,
		Attrs: map[string]any{"product": about.FullName, "version": about.Version, "build": about.Build, "api_type": about.ApiType}})
	m := view.NewManager(k.c)
	v, err := m.CreateContainerView(ctx, k.c.ServiceContent.RootFolder, []string{"Datacenter", "ClusterComputeResource", "HostSystem", "Datastore"}, true)
	if err != nil {
		return nil, err
	}
	defer v.Destroy(context.Background())
	var dcs []mo.Datacenter
	if err := v.Retrieve(ctx, []string{"Datacenter"}, []string{"name"}, &dcs); err != nil {
		return nil, err
	}
	for _, d := range dcs {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "vsphere.datacenter", Name: d.Name, ProviderRef: ref(d.Self)})
		rel(root, ref(d.Self), "contains")
	}
	var cls []mo.ClusterComputeResource
	if err := v.Retrieve(ctx, []string{"ClusterComputeResource"}, []string{"name", "summary", "host"}, &cls); err != nil {
		return nil, err
	}
	for _, c := range cls {
		attrs := map[string]any{"hosts": len(c.Host)}
		if s := c.Summary.GetComputeResourceSummary(); s != nil {
			attrs["cpu_mhz"], attrs["memory_bytes"], attrs["effective_hosts"] = s.TotalCpu, s.TotalMemory, s.NumEffectiveHosts
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "vsphere.cluster", Name: c.Name, ProviderRef: ref(c.Self), Attrs: attrs})
		for _, h := range c.Host {
			rel(ref(c.Self), ref(h), "contains")
		}
	}
	var hosts []mo.HostSystem
	if err := v.Retrieve(ctx, []string{"HostSystem"}, []string{"name", "runtime.connectionState", "runtime.powerState", "runtime.inMaintenanceMode", "summary.hardware", "summary.config.product"}, &hosts); err != nil {
		return nil, err
	}
	for _, h := range hosts {
		attrs := map[string]any{}
		if hw := h.Summary.Hardware; hw != nil {
			attrs["cpu_cores"], attrs["memory_bytes"], attrs["model"] = hw.NumCpuCores, hw.MemorySize, hw.Model
		}
		if pr := h.Summary.Config.Product; pr != nil {
			attrs["version"] = pr.Version
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "vsphere.host", Name: h.Name, ProviderRef: ref(h.Self), Attrs: attrs,
			ObservedState: map[string]any{"connection": string(h.Runtime.ConnectionState), "power": string(h.Runtime.PowerState), "maintenance": h.Runtime.InMaintenanceMode}})
	}
	var dss []mo.Datastore
	if err := v.Retrieve(ctx, []string{"Datastore"}, []string{"name", "summary"}, &dss); err != nil {
		return nil, err
	}
	for _, d := range dss {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "vsphere.datastore", Name: d.Name, ProviderRef: ref(d.Self),
			Attrs:         map[string]any{"type": d.Summary.Type, "capacity_bytes": d.Summary.Capacity},
			ObservedState: map[string]any{"free_bytes": d.Summary.FreeSpace, "accessible": d.Summary.Accessible}})
	}
	vms, err := k.vms(ctx)
	if err != nil {
		return nil, err
	}
	for _, vm := range vms {
		typ := "vsphere.vm"
		if isTemplate(&vm) {
			typ = "vsphere.template"
		}
		attrs := map[string]any{"snapshots": len(snapshots(&vm))}
		if vm.Config != nil {
			attrs["cpus"], attrs["memory_mb"], attrs["guest_os"] = vm.Config.Hardware.NumCPU, vm.Config.Hardware.MemoryMB, vm.Config.GuestFullName
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: vm.Name, ProviderRef: ref(vm.Self), Attrs: attrs,
			ObservedState: map[string]any{"power": power(&vm), "tools": vm.Guest.ToolsRunningStatus}})
		if vm.Runtime.Host != nil {
			rel(ref(*vm.Runtime.Host), ref(vm.Self), "hosts")
		}
		for _, ds := range vm.Datastore {
			rel(ref(vm.Self), ref(ds), "depends_on")
		}
	}
	o.Coverage = map[string]any{"datacenters": len(dcs), "clusters": len(cls), "hosts": len(hosts), "datastores": len(dss), "vms": len(vms)}
	return o, nil
}

// waitTask waits for a vSphere task and returns its fault message on failure.
func waitTask(ctx context.Context, t *object.Task) error {
	if err := t.Wait(ctx); err != nil {
		return provider.Business("vSphere task failed: %s", err.Error())
	}
	return nil
}

// refresh reads one machine again by reference.
func (k *conn) refresh(ctx context.Context, r types.ManagedObjectReference) (*mo.VirtualMachine, error) {
	var vm mo.VirtualMachine
	err := property.DefaultCollector(k.c).RetrieveOne(ctx, r, vmProps, &vm)
	return &vm, err
}

func newCollector(k *conn) *property.Collector { return property.DefaultCollector(k.c) }

func newView(k *conn) *view.Manager { return view.NewManager(k.c) }
