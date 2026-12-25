package libvirt

import (
	"context"
	"fmt"
	"strings"
	"time"

	golibvirt "github.com/digitalocean/go-libvirt"

	"github.com/aetherion/aetherion/pkg/provider"
)

type params struct {
	name, pool, base, network, state string
	memMB, vcpus, diskGB, timeoutS   int
	start                            bool
}

func parse(r provider.ChangeRequest) (params, error) {
	p := params{name: provider.StringParam(r.Params, "name"), pool: provider.StringParam(r.Params, "pool"), base: provider.StringParam(r.Params, "base_volume"),
		network: provider.StringParam(r.Params, "network"), state: provider.StringParam(r.Params, "state"),
		memMB: provider.IntParam(r.Params, "memory_mb", 512), vcpus: provider.IntParam(r.Params, "vcpus", 1), diskGB: provider.IntParam(r.Params, "disk_gb", 10),
		timeoutS: provider.IntParam(r.Params, "timeout_s", 120), start: provider.BoolParam(r.Params, "start", true)}
	if !nameRe.MatchString(p.name) {
		return p, provider.Business("name must be 2-63 lowercase letters, digits or dashes, starting with a letter")
	}
	if p.pool == "" {
		p.pool = "default"
	}
	for _, v := range []string{p.pool, p.base, p.network} {
		if v != "" && !objRe.MatchString(v) {
			return p, provider.Business("invalid pool, base_volume or network name %q", v)
		}
	}
	switch r.Operation {
	case "libvirt.create_vm":
		if p.memMB < 32 || p.memMB > 1<<20 || p.vcpus < 1 || p.vcpus > 256 || p.diskGB < 1 || p.diskGB > 65536 {
			return p, provider.Business("memory_mb [32, 1048576], vcpus [1, 256] and disk_gb [1, 65536] are required")
		}
	case "libvirt.set_power":
		if p.state != "running" && p.state != "shutoff" && p.state != "off" {
			return p, provider.Business("state must be running, shutoff (graceful) or off (forced)")
		}
		if p.timeoutS < 5 || p.timeoutS > 3600 {
			return p, provider.Business("timeout_s must be 5-3600")
		}
	case "libvirt.delete_vm":
	default:
		return p, provider.Business("unknown operation %q", r.Operation)
	}
	return p, nil
}

func (c config) ref(name string) string {
	return "libvirt://" + c.host + ":" + fmt.Sprint(c.port) + "/" + c.uri + "/domain/" + name
}

func rootVolume(name string) string { return name + "-root.qcow2" }

// vmState is what the guards and verification read.
type vmState struct {
	exists, managed bool
	state           string
	d               *domainXML
	dom             golibvirt.Domain
}

func readVM(l *golibvirt.Libvirt, name string) (vmState, error) {
	dom, err := l.DomainLookupByName(name)
	if golibvirt.IsNotFound(err) {
		return vmState{}, nil
	}
	if err != nil {
		return vmState{}, classify(err)
	}
	st, _, err := l.DomainGetState(dom, 0)
	if err != nil {
		return vmState{}, classify(err)
	}
	d, err := readDomain(l, dom)
	if err != nil {
		return vmState{}, err
	}
	return vmState{exists: true, managed: d.Metadata.VM != nil, state: stateNames[golibvirt.DomainState(st)], d: d, dom: dom}, nil
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xmlEscapeTo(&b, s)
	return b.String()
}

func xmlEscapeTo(b *strings.Builder, s string) error {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	_, err := b.WriteString(r.Replace(s))
	return err
}

func volumeXML(p params, basePath string) string {
	backing := ""
	if basePath != "" {
		backing = `<backingStore><path>` + xmlEscape(basePath) + `</path><format type="qcow2"/></backingStore>`
	}
	return fmt.Sprintf(`<volume><name>%s</name><capacity unit="GiB">%d</capacity><target><format type="qcow2"/></target>%s</volume>`, rootVolume(p.name), p.diskGB, backing)
}

func domainDef(p params, diskPath, dtype string) string {
	nic := ""
	if p.network != "" {
		nic = `<interface type="network"><source network="` + xmlEscape(p.network) + `"/><model type="virtio"/></interface>`
	}
	return fmt.Sprintf(`<domain type="%s"><name>%s</name><memory unit="MiB">%d</memory><vcpu>%d</vcpu>
<metadata><aeth:vm xmlns:aeth="%s"><aeth:volume>%s/%s</aeth:volume></aeth:vm></metadata>
<os><type arch="x86_64">hvm</type><boot dev="hd"/></os><features><acpi/></features><on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash>
<devices><disk type="file" device="disk"><driver name="qemu" type="qcow2"/><source file="%s"/><target dev="vda" bus="virtio"/></disk>%s<serial type="pty"/><console type="pty"/></devices></domain>`,
		dtype, p.name, p.memMB, p.vcpus, metaNS, xmlEscape(p.pool), rootVolume(p.name), xmlEscape(diskPath), nic)
}

// domainType is kvm when the host offers it, else qemu (TCG).
func domainType(l *golibvirt.Libvirt) string {
	caps, err := l.ConnectGetCapabilities()
	if err == nil && strings.Contains(caps, `<domain type='kvm'`) {
		return "kvm"
	}
	return "qemu"
}

// Plan reads the current state and states the exact steps.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	l, c, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer l.Disconnect()
	vm, err := readVM(l, ps.name)
	if err != nil {
		return nil, err
	}
	ref := c.ref(ps.name)
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": vm.exists, "managed": vm.managed, "previous_state": vm.state}}
	noop := func(detail string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "libvirt.domain", ProviderRef: ref, Detail: detail}}
		return pl, nil
	}
	if vm.exists && !vm.managed {
		return nil, provider.Business("domain %s was not created by AETHERION and is never changed", ps.name)
	}
	switch r.Operation {
	case "libvirt.create_vm":
		if vm.exists {
			return noop("exists (" + vm.state + ")")
		}
		pool, err := l.StoragePoolLookupByName(ps.pool)
		if err != nil {
			return nil, classify(err)
		}
		st, _, _, avail, err := l.StoragePoolGetInfo(pool)
		if err != nil {
			return nil, classify(err)
		}
		if st != uint8(golibvirt.StoragePoolRunning) {
			return nil, provider.Business("storage pool %s is not active", ps.pool)
		}
		if _, err := l.StorageVolLookupByName(pool, rootVolume(ps.name)); err == nil {
			return nil, provider.WithCode(provider.Business("volume %s already exists in pool %s", rootVolume(ps.name), ps.pool), provider.CodeConflict)
		}
		if ps.base != "" {
			if _, err := l.StorageVolLookupByName(pool, ps.base); err != nil {
				return nil, classify(err)
			}
		}
		if ps.network != "" {
			n, err := l.NetworkLookupByName(ps.network)
			if err != nil {
				return nil, classify(err)
			}
			if a, _ := l.NetworkIsActive(n); a != 1 {
				return nil, provider.Business("network %s is not active", ps.network)
			}
		}
		if uint64(ps.diskGB)<<30 > avail {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("the pool has %d bytes free; the thin %d GiB volume can fill it", avail, ps.diskGB))
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "libvirt.volume", ProviderRef: ref + "/volume/" + rootVolume(ps.name), Detail: fmt.Sprintf("%d GiB qcow2 in %s", ps.diskGB, ps.pool)},
			{Action: "create", Type: "libvirt.domain", ProviderRef: ref, Detail: fmt.Sprintf("%d MiB, %d vCPU, start=%v", ps.memMB, ps.vcpus, ps.start)}}
		pl.Statements = []string{"vol-create " + ps.pool + " " + rootVolume(ps.name), "define " + ps.name}
		if ps.start {
			pl.Statements = append(pl.Statements, "start "+ps.name)
		}
	case "libvirt.set_power":
		if !vm.exists {
			return nil, provider.WithCode(provider.Business("domain %s does not exist", ps.name), provider.CodeNotFound)
		}
		want := ps.state
		if want == "off" {
			want = "shutoff"
		}
		if vm.state == want {
			return noop("already " + vm.state)
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "libvirt.domain", ProviderRef: ref, Detail: vm.state + " -> " + ps.state}}
		pl.Statements = []string{map[string]string{"running": "start", "shutoff": "shutdown", "off": "destroy"}[ps.state] + " " + ps.name}
		if ps.state == "off" {
			pl.Warnings = append(pl.Warnings, "forcing a domain off is like pulling the power cord; unsaved guest data is lost")
		}
	case "libvirt.delete_vm":
		if !vm.exists {
			return noop("already absent")
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "libvirt.domain", ProviderRef: ref, Detail: vm.state}}
		for _, v := range vm.d.Metadata.VM.Volumes {
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "delete", Type: "libvirt.volume", ProviderRef: ref + "/volume/" + v, Detail: "created by AETHERION"})
		}
		pl.Statements = []string{"destroy " + ps.name, "undefine " + ps.name}
		pl.Warnings = append(pl.Warnings, "the domain's volumes and their data are deleted")
	}
	return pl, nil
}

// Apply re-checks the guards and acts.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	l, _, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer l.Disconnect()
	vm, err := readVM(l, ps.name)
	if err != nil {
		return nil, err
	}
	if vm.exists && !vm.managed {
		return nil, provider.Business("domain %s was not created by AETHERION", ps.name)
	}
	var out []string
	switch r.Operation {
	case "libvirt.create_vm":
		if vm.exists {
			return &provider.ApplyResult{Applied: false, Output: []string{"domain already exists"}}, nil
		}
		pool, err := l.StoragePoolLookupByName(ps.pool)
		if err != nil {
			return nil, classify(err)
		}
		basePath := ""
		if ps.base != "" {
			bv, err := l.StorageVolLookupByName(pool, ps.base)
			if err != nil {
				return nil, classify(err)
			}
			if basePath, err = l.StorageVolGetPath(bv); err != nil {
				return nil, classify(err)
			}
		}
		vol, err := l.StorageVolCreateXML(pool, volumeXML(ps, basePath), 0)
		if err != nil {
			return nil, classify(err)
		}
		out = append(out, "created volume "+vol.Name)
		path, err := l.StorageVolGetPath(vol)
		if err != nil {
			return &provider.ApplyResult{Applied: true, Output: out}, classify(err)
		}
		def := domainDef(ps, path, domainType(l))
		dom, err := l.DomainDefineXML(def)
		if err != nil {
			_ = l.StorageVolDelete(vol, 0)
			return &provider.ApplyResult{Applied: false, Output: append(out, "removed volume "+vol.Name)}, classify(err)
		}
		out = append(out, "defined "+dom.Name)
		if ps.start {
			if err := l.DomainCreate(dom); err != nil {
				return &provider.ApplyResult{Applied: true, Output: out}, classify(err)
			}
			out = append(out, "started "+dom.Name)
		}
	case "libvirt.set_power":
		if !vm.exists {
			return nil, provider.WithCode(provider.Business("domain %s does not exist", ps.name), provider.CodeNotFound)
		}
		switch ps.state {
		case "running":
			if vm.state == "running" {
				return &provider.ApplyResult{Applied: false, Output: []string{"already running"}}, nil
			}
			if err := l.DomainCreate(vm.dom); err != nil {
				return nil, classify(err)
			}
			out = append(out, "started")
		case "off":
			if vm.state == "shutoff" {
				return &provider.ApplyResult{Applied: false, Output: []string{"already shut off"}}, nil
			}
			if err := l.DomainDestroy(vm.dom); err != nil {
				return nil, classify(err)
			}
			out = append(out, "forced off")
		case "shutoff":
			if vm.state == "shutoff" {
				return &provider.ApplyResult{Applied: false, Output: []string{"already shut off"}}, nil
			}
			if err := l.DomainShutdown(vm.dom); err != nil {
				return nil, classify(err)
			}
			deadline := time.Now().Add(time.Duration(ps.timeoutS) * time.Second)
			for {
				st, _, err := l.DomainGetState(vm.dom, 0)
				if err == nil && golibvirt.DomainState(st) == golibvirt.DomainShutoff {
					break
				}
				if time.Now().After(deadline) {
					return &provider.ApplyResult{Applied: true, Output: []string{"shutdown requested"}}, provider.Business("the guest did not shut down within %d s; it may ignore ACPI; use state off to force it", ps.timeoutS)
				}
				select {
				case <-ctx.Done():
					return &provider.ApplyResult{Applied: true, Output: []string{"shutdown requested"}}, ctx.Err()
				case <-time.After(time.Second):
				}
			}
			out = append(out, "shut down")
		}
	case "libvirt.delete_vm":
		if !vm.exists {
			return &provider.ApplyResult{Applied: false, Output: []string{"domain already absent"}}, nil
		}
		if vm.state != "shutoff" {
			if err := l.DomainDestroy(vm.dom); err != nil {
				return nil, classify(err)
			}
			out = append(out, "forced off")
		}
		if err := l.DomainUndefineFlags(vm.dom, golibvirt.DomainUndefineManagedSave|golibvirt.DomainUndefineNvram); err != nil {
			return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, classify(err)
		}
		out = append(out, "undefined "+ps.name)
		for _, v := range vm.d.Metadata.VM.Volumes {
			poolName, volName, ok := strings.Cut(v, "/")
			if !ok {
				continue
			}
			pool, err := l.StoragePoolLookupByName(poolName)
			if err != nil {
				return &provider.ApplyResult{Applied: true, Output: out}, classify(err)
			}
			vol, err := l.StorageVolLookupByName(pool, volName)
			if err != nil {
				if strings.Contains(err.Error(), "not found") || strings.Contains(strings.ToLower(err.Error()), "no storage vol") {
					continue
				}
				return &provider.ApplyResult{Applied: true, Output: out}, classify(err)
			}
			if err := l.StorageVolDelete(vol, golibvirt.StorageVolDeleteNormal); err != nil {
				return &provider.ApplyResult{Applied: true, Output: out}, classify(err)
			}
			out = append(out, "deleted volume "+v)
		}
	}
	return &provider.ApplyResult{Applied: true, Output: out}, nil
}

// Verify re-reads the domain.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	l, _, err := open(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer l.Disconnect()
	vm, err := readVM(l, ps.name)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "libvirt.create_vm":
		checks = append(checks, provider.Check{Name: "domain exists", Passed: vm.exists})
		if vm.exists {
			want := "shutoff"
			if ps.start {
				want = "running"
			}
			disk := ""
			if len(vm.d.Devices.Disks) > 0 {
				disk = vm.d.Devices.Disks[0].Source.File
			}
			checks = append(checks, provider.Check{Name: "state is " + want, Passed: vm.state == want, Detail: vm.state},
				provider.Check{Name: fmt.Sprintf("memory is %d MiB", ps.memMB), Passed: memoryMB(vm.d) == uint64(ps.memMB), Detail: fmt.Sprint(memoryMB(vm.d))},
				provider.Check{Name: fmt.Sprintf("%d vCPU", ps.vcpus), Passed: vm.d.VCPU == ps.vcpus, Detail: fmt.Sprint(vm.d.VCPU)},
				provider.Check{Name: "root volume attached", Passed: strings.HasSuffix(disk, "/"+rootVolume(ps.name)), Detail: disk})
			if ps.network != "" {
				ok := false
				for _, n := range vm.d.Devices.Interfaces {
					ok = ok || n.Source.Network == ps.network
				}
				checks = append(checks, provider.Check{Name: "NIC on " + ps.network, Passed: ok})
			}
		}
	case "libvirt.set_power":
		want := ps.state
		if want == "off" {
			want = "shutoff"
		}
		checks = append(checks, provider.Check{Name: "state is " + want, Passed: vm.exists && vm.state == want, Detail: vm.state})
	case "libvirt.delete_vm":
		checks = append(checks, provider.Check{Name: "domain is gone", Passed: !vm.exists})
		if pool, err := l.StoragePoolLookupByName(ps.pool); err == nil {
			_, err := l.StorageVolLookupByName(pool, rootVolume(ps.name))
			checks = append(checks, provider.Check{Name: "root volume is gone", Passed: err != nil})
		}
	}
	out := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
