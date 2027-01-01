// Package libvirt is the first-party libvirt / KVM provider (CAP-INT-010): discovery of the
// hypervisor, its domains (virtual machines), storage pools and volumes, and networks over
// libvirt's RPC protocol, and virtual machine lifecycle changes (create with a thin qcow2
// root volume, power state, delete) on domains it created. The client is pure Go
// (go-libvirt), so no libvirt client libraries are needed on the worker.
package libvirt

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	golibvirt "github.com/digitalocean/go-libvirt"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "libvirt"

// metaNS marks domains AETHERION created; only those are changed or deleted.
const metaNS = "https://aetherion.dev/libvirt/1"

// Provider implements provider.Provider for libvirt.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	objRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	uriRe  = regexp.MustCompile(`^(qemu|test|lxc|xen|ch):///[a-z]+$`)
)

type config struct {
	host, uri string
	port      int
}

func parseConfig(m map[string]any) (config, error) {
	c := config{host: provider.StringParam(m, "host"), port: provider.IntParam(m, "port", 16509), uri: provider.StringParam(m, "uri")}
	if c.uri == "" {
		c.uri = "qemu:///system"
	}
	var errs []error
	if c.host == "" || strings.ContainsAny(c.host, "/?#@ ;()") {
		errs = append(errs, errors.New("host is required"))
	}
	if c.port <= 0 || c.port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if !uriRe.MatchString(c.uri) {
		errs = append(errs, errors.New("uri must be a local driver URI such as qemu:///system"))
	}
	if t := provider.StringParam(m, "transport"); t != "" && t != "tcp" {
		errs = append(errs, errors.New("transport must be tcp (TLS and SSH are not supported yet)"))
	}
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	name := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Domain name: 2-63 lowercase letters, digits or dashes"}
	return provider.Capabilities{
		Name: Name, DisplayName: "libvirt / KVM", Category: "virtualization", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"libvirt 10.0 with QEMU 8.2 (TCG, Ubuntu 24.04 container)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 16509},
			{Name: "transport", Type: "string", Default: "tcp", Description: "tcp: libvirtd's TCP listener; keep it on a protected network or tunnel"},
			{Name: "uri", Type: "string", Default: "qemu:///system", Description: "Driver URI opened on the host"}},
		SecretHint: "None for the tcp transport (libvirtd's auth_tcp must allow the worker).",
		Operations: []provider.OperationSpec{
			{Name: "libvirt.create_vm", Title: "Create virtual machine", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Creates a thin qcow2 root volume in a storage pool (optionally backed by a base image volume), defines the domain with optional NIC on a libvirt network, and starts it.",
				Rollback:    "libvirt.delete_vm",
				Params: []provider.ParamSpec{name, {Name: "memory_mb", Type: "int", Default: 512}, {Name: "vcpus", Type: "int", Default: 1},
					{Name: "disk_gb", Type: "int", Default: 10}, {Name: "pool", Type: "string", Default: "default"}, {Name: "base_volume", Type: "string", Description: "Volume in the pool to use as a qcow2 backing file"},
					{Name: "network", Type: "string", Description: "libvirt network for a virtio NIC; none when empty"}, {Name: "start", Type: "bool", Default: true}}},
			{Name: "libvirt.set_power", Title: "Set power state", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "running starts the domain; shutoff asks the guest to shut down (ACPI) and waits; off forces it off.",
				Rollback:    "set the previous state recorded in the plan",
				Undo:        []provider.Undo{{Operation: "libvirt.set_power", Params: map[string]any{"name": "$param:name", "state": "$fact:previous_state"}, Values: map[string]map[string]any{"state": {"running": "running", "shutoff": "shutoff"}}}},
				Params:      []provider.ParamSpec{name, {Name: "state", Type: "string", Required: true}, {Name: "timeout_s", Type: "int", Default: 120}}},
			{Name: "libvirt.delete_vm", Title: "Delete virtual machine", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Forces the domain off, undefines it and deletes the volumes AETHERION created for it. Refused for domains AETHERION did not create.",
				Rollback:    "none: the volumes are deleted", Params: []provider.ParamSpec{name}},
		},
		Limitations: []string{"Only the TCP transport is supported; TLS and SSH transports are not yet.",
			"Changes are limited to domains AETHERION created (marked in the domain metadata); others are discovered only.",
			"Guest operating systems are not installed or configured; give a base_volume with a prepared image.",
			"Snapshots, migration and hot-plug are not supported.",
			"Tested with QEMU under TCG (no /dev/kvm) in a container; graceful shutdown was not exercised because the test guest has no operating system."},
		CatalogIDs: []string{"CAP-INT-010"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type dialer struct{ addr string }

func (d dialer) Dial() (net.Conn, error) { return netguard.Dialer(10*time.Second).Dial("tcp", d.addr) }

func open(ctx context.Context, conn provider.Connection) (*golibvirt.Libvirt, config, error) {
	c, err := parseConfig(conn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	l := golibvirt.NewWithDialer(dialer{net.JoinHostPort(c.host, strconv.Itoa(c.port))})
	done := make(chan error, 1)
	go func() { done <- l.ConnectToURI(golibvirt.ConnectURI(c.uri)) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		go func() { <-done; _ = l.Disconnect() }()
		return nil, c, ctx.Err()
	}
	if err != nil {
		return nil, c, classify(err)
	}
	return l, c, nil
}

func classify(err error) error {
	var le golibvirt.Error
	if errors.As(err, &le) {
		switch golibvirt.ErrorNumber(le.Code) {
		case golibvirt.ErrAuthFailed, golibvirt.ErrAuthCancelled, golibvirt.ErrAuthUnavailable, golibvirt.ErrAccessDenied:
			return provider.WithCode(provider.Permanent("access denied", err), provider.CodeAuth)
		case golibvirt.ErrNoDomain, golibvirt.ErrNoNetwork, golibvirt.ErrNoStoragePool, golibvirt.ErrNoStorageVol:
			return provider.WithCode(provider.Business("%s", le.Message), provider.CodeNotFound)
		case golibvirt.ErrOperationInvalid, golibvirt.ErrDomExist, golibvirt.ErrStorageVolExist:
			return provider.WithCode(provider.Business("%s", le.Message), provider.CodeConflict)
		}
		return provider.Business("libvirt error %d: %s", le.Code, le.Message)
	}
	if netguard.IsRefused(err) {
		return provider.Permanent("egress refused", err)
	}
	return provider.WithCode(provider.Transient("libvirt unreachable", err), provider.CodeUnavailable)
}

// Health connects and reads the hypervisor version.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	l, _, err := open(ctx, conn)
	if err != nil {
		return err
	}
	defer l.Disconnect()
	if _, err := l.ConnectGetVersion(); err != nil {
		return classify(err)
	}
	return nil
}

var stateNames = map[golibvirt.DomainState]string{golibvirt.DomainNostate: "nostate", golibvirt.DomainRunning: "running", golibvirt.DomainBlocked: "blocked",
	golibvirt.DomainPaused: "paused", golibvirt.DomainShutdown: "shutting_down", golibvirt.DomainShutoff: "shutoff", golibvirt.DomainCrashed: "crashed", golibvirt.DomainPmsuspended: "suspended"}

func version(v uint64) string { return fmt.Sprintf("%d.%d.%d", v/1000000, (v/1000)%1000, v%1000) }

// domainXML is the part of a domain definition that discovery and verification read.
type domainXML struct {
	Name   string `xml:"name"`
	UUID   string `xml:"uuid"`
	Memory struct {
		Unit  string `xml:"unit,attr"`
		Value uint64 `xml:",chardata"`
	} `xml:"memory"`
	VCPU     int `xml:"vcpu"`
	Metadata struct {
		VM *struct {
			Volumes []string `xml:"volume"`
		} `xml:"https://aetherion.dev/libvirt/1 vm"`
	} `xml:"metadata"`
	Devices struct {
		Disks []struct {
			Device string `xml:"device,attr"`
			Source struct {
				File   string `xml:"file,attr"`
				Pool   string `xml:"pool,attr"`
				Volume string `xml:"volume,attr"`
			} `xml:"source"`
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
		} `xml:"disk"`
		Interfaces []struct {
			Type   string `xml:"type,attr"`
			Source struct {
				Network string `xml:"network,attr"`
				Bridge  string `xml:"bridge,attr"`
			} `xml:"source"`
			MAC struct {
				Address string `xml:"address,attr"`
			} `xml:"mac"`
		} `xml:"interface"`
	} `xml:"devices"`
}

func memoryMB(d *domainXML) uint64 {
	switch strings.ToLower(d.Memory.Unit) {
	case "", "kib", "k":
		return d.Memory.Value / 1024
	case "mib", "m":
		return d.Memory.Value
	case "gib", "g":
		return d.Memory.Value * 1024
	case "b", "bytes":
		return d.Memory.Value >> 20
	}
	return d.Memory.Value / 1024
}

func readDomain(l *golibvirt.Libvirt, dom golibvirt.Domain) (*domainXML, error) {
	x, err := l.DomainGetXMLDesc(dom, golibvirt.DomainXMLInactive)
	if err != nil {
		return nil, classify(err)
	}
	var d domainXML
	if err := xml.Unmarshal([]byte(x), &d); err != nil {
		return nil, provider.Business("unreadable domain XML: %v", err)
	}
	return &d, nil
}

// Discover reads the hypervisor, domains, storage pools and volumes, and networks.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	l, c, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer l.Disconnect()
	host, err := l.ConnectGetHostname()
	if err != nil {
		return nil, classify(err)
	}
	hv, _ := l.ConnectGetVersion()
	lv, _ := l.ConnectGetLibVersion()
	model, mem, cpus, mhz, _, _, _, _, err := l.NodeGetInfo()
	if err != nil {
		return nil, classify(err)
	}
	var mb []byte
	for _, ch := range model {
		if ch == 0 {
			break
		}
		mb = append(mb, byte(ch))
	}
	srv := "libvirt://" + net.JoinHostPort(c.host, strconv.Itoa(c.port)) + "/" + c.uri
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "libvirt RPC", "uri": c.uri, "not_inspected": []string{"guest operating systems", "snapshots"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "libvirt.host", Name: host, ProviderRef: srv,
		Attrs:         map[string]any{"hypervisor_version": version(hv), "libvirt_version": version(lv), "cpu_model": string(mb), "cpus": cpus, "mhz": mhz, "memory_mb": mem / 1024, "uri": c.uri},
		ObservedState: map[string]any{"reachable": true}})
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	volByPath := map[string]string{}
	pools, _, err := l.ConnectListAllStoragePools(1, 0)
	if err != nil {
		o.NotRead("storage pools not readable: "+err.Error(), provider.Scope{Type: "libvirt.storage_pool"}, provider.Scope{Type: "libvirt.volume"})
	}
	for _, pool := range pools {
		st, capa, alloc, avail, err := l.StoragePoolGetInfo(pool)
		if err != nil {
			o.NotRead("storage pool "+pool.Name+" not readable: "+err.Error(), provider.Scope{Under: srv + "/pool/" + pool.Name})
			continue
		}
		pref := srv + "/pool/" + pool.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "libvirt.storage_pool", Name: pool.Name, ProviderRef: pref,
			ObservedState: map[string]any{"active": st == uint8(golibvirt.StoragePoolRunning), "capacity_bytes": capa, "allocation_bytes": alloc, "available_bytes": avail}})
		rel(srv, pref, "contains")
		if st != uint8(golibvirt.StoragePoolRunning) {
			// An inactive pool lists no volumes; they are still on disk.
			o.NotRead("", provider.Scope{Under: pref + "/volume/"})
			continue
		}
		vols, _, err := l.StoragePoolListAllVolumes(pool, 1, 0)
		if err != nil {
			o.NotRead("volumes of "+pool.Name+" not readable: "+err.Error(), provider.Scope{Under: pref + "/volume/"})
			continue
		}
		for _, v := range vols {
			_, vc, va, err := l.StorageVolGetInfo(v)
			if err != nil {
				continue
			}
			path, _ := l.StorageVolGetPath(v)
			vref := pref + "/volume/" + v.Name
			volByPath[path] = vref
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "libvirt.volume", Name: pool.Name + "/" + v.Name, ProviderRef: vref,
				Attrs: map[string]any{"path": path}, ObservedState: map[string]any{"capacity_bytes": vc, "allocation_bytes": va}})
			rel(pref, vref, "contains")
		}
	}
	nets, _, err := l.ConnectListAllNetworks(1, 0)
	if err != nil {
		o.NotRead("networks not readable: "+err.Error(), provider.Scope{Type: "libvirt.network"})
	}
	for _, n := range nets {
		active, _ := l.NetworkIsActive(n)
		bridge, _ := l.NetworkGetBridgeName(n)
		nref := srv + "/network/" + n.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "libvirt.network", Name: n.Name, ProviderRef: nref,
			Attrs: map[string]any{"bridge": bridge}, ObservedState: map[string]any{"active": active == 1}})
		rel(srv, nref, "contains")
	}
	doms, _, err := l.ConnectListAllDomains(1, 0)
	if err != nil {
		return nil, classify(err)
	}
	for _, dom := range doms {
		st, _, err := l.DomainGetState(dom, 0)
		if err != nil {
			continue
		}
		d, err := readDomain(l, dom)
		if err != nil {
			o.NotRead("domain "+dom.Name+": "+err.Error(), provider.Scope{Type: "libvirt.domain", Under: srv + "/domain/" + dom.Name})
			continue
		}
		auto, _ := l.DomainGetAutostart(dom)
		dref := srv + "/domain/" + dom.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "libvirt.domain", Name: dom.Name, ProviderRef: dref,
			Attrs:         map[string]any{"uuid": d.UUID, "vcpus": d.VCPU, "memory_mb": memoryMB(d), "managed_by_aetherion": d.Metadata.VM != nil},
			ObservedState: map[string]any{"state": stateNames[golibvirt.DomainState(st)], "autostart": auto == 1}})
		rel(srv, dref, "hosts")
		for _, disk := range d.Devices.Disks {
			if v, ok := volByPath[disk.Source.File]; ok {
				rel(dref, v, "uses")
			}
		}
		for _, nic := range d.Devices.Interfaces {
			if nic.Source.Network != "" {
				rel(dref, srv+"/network/"+nic.Source.Network, "connected_to")
			}
		}
	}
	return o, nil
}
