package ssh

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// discoveryScript prints labelled sections; every command is read-only.
const discoveryScript = `echo '##hostname'; hostname 2>/dev/null || cat /proc/sys/kernel/hostname
echo '##uname'; uname -srm
echo '##os'; cat /etc/os-release 2>/dev/null
echo '##cpu'; grep -c ^processor /proc/cpuinfo
echo '##mem'; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
echo '##uptime'; cat /proc/uptime
echo '##virt'; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null; [ -f /.dockerenv ] && echo container-docker; grep -qa container= /proc/1/environ 2>/dev/null && echo container
echo '##df'; df -P -k 2>/dev/null
echo '##net'; for i in /sys/class/net/*; do n=${i##*/}; echo "$n $(cat $i/address 2>/dev/null) $(cat $i/operstate 2>/dev/null) $(cat $i/mtu 2>/dev/null)"; done
echo '##tcp'; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null
echo '##end'`

func sections(out string) map[string][]string {
	m := map[string][]string{}
	cur := ""
	for _, l := range strings.Split(out, "\n") {
		if s, ok := strings.CutPrefix(l, "##"); ok {
			cur = s
			continue
		}
		if cur != "" && strings.TrimSpace(l) != "" {
			m[cur] = append(m[cur], l)
		}
	}
	return m
}

// Discover reads host facts.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	s, err := dial(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	out, _, _, err := s.run(ctx, "sh -c "+quote(discoveryScript), nil)
	if err != nil {
		return nil, err
	}
	sec := sections(out)
	if _, ok := sec["end"]; !ok && !strings.Contains(out, "##end") {
		return nil, provider.Transient("discovery output was cut short", nil)
	}
	first := func(k string) string {
		if v := sec[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"sources": []string{"/proc", "/sys/class/net", "/etc/os-release", "df"},
		"not_inspected": []string{"packages", "systemd units", "processes", "file contents"}}}
	hostRef := "ssh://" + s.cfg.addr
	osName, osVersion := "", ""
	for _, l := range sec["os"] {
		k, v, _ := strings.Cut(l, "=")
		v = strings.Trim(v, `"`)
		switch k {
		case "PRETTY_NAME":
			osName = v
		case "VERSION_ID":
			osVersion = v
		}
	}
	cpus, _ := strconv.Atoi(first("cpu"))
	var memKB, availKB int64
	for _, l := range sec["mem"] {
		f := strings.Fields(l)
		if len(f) >= 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			if f[0] == "MemTotal:" {
				memKB = n
			} else {
				availKB = n
			}
		}
	}
	upSec := 0.0
	if f := strings.Fields(first("uptime")); len(f) > 0 {
		upSec, _ = strconv.ParseFloat(f[0], 64)
	}
	kind := "unknown"
	virt := strings.ToLower(strings.Join(sec["virt"], " "))
	switch {
	case strings.Contains(virt, "container"):
		kind = "container"
	case strings.Contains(virt, "kvm") || strings.Contains(virt, "qemu") || strings.Contains(virt, "vmware") || strings.Contains(virt, "virtualbox") ||
		strings.Contains(virt, "amazon ec2") || strings.Contains(virt, "google") || strings.Contains(virt, "microsoft"):
		kind = "virtual_machine"
	case virt != "":
		kind = "bare_metal"
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "host", Name: first("hostname"), ProviderRef: hostRef,
		Attrs: map[string]any{"cpu": cpus, "memory_gb": int(memKB / 1024 / 1024), "memory_kb": memKB, "os": osName, "os_version": osVersion,
			"kernel": first("uname"), "machine_kind": kind, "hardware": strings.Join(sec["virt"], " "), "address": s.cfg.addr},
		ObservedState: map[string]any{"reachable": true, "uptime_seconds": int64(upSec), "memory_available_kb": availKB}})
	add := func(typ, name, ref string, attrs, state map[string]any) {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: hostRef, DstRef: ref, Type: "contains", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	for i, l := range sec["df"] {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 || strings.HasPrefix(f[0], "tmpfs") || f[0] == "overlay" && f[5] != "/" {
			continue
		}
		total, _ := strconv.ParseInt(f[1], 10, 64)
		used, _ := strconv.ParseInt(f[2], 10, 64)
		if total == 0 {
			continue
		}
		add("host.filesystem", f[5], hostRef+"#fs:"+f[5], map[string]any{"device": f[0], "size_kb": total, "mount": f[5]},
			map[string]any{"used_kb": used, "used_percent": int(used * 100 / total)})
	}
	for _, l := range sec["net"] {
		f := strings.Fields(l)
		if len(f) < 1 || f[0] == "lo" {
			continue
		}
		attrs := map[string]any{}
		state := map[string]any{}
		if len(f) > 1 {
			attrs["mac"] = f[1]
		}
		if len(f) > 2 {
			state["operstate"] = f[2]
		}
		if len(f) > 3 {
			attrs["mtu"], _ = strconv.Atoi(f[3])
		}
		add("host.interface", f[0], hostRef+"#if:"+f[0], attrs, state)
	}
	seen := map[string]bool{}
	for _, l := range sec["tcp"] {
		f := strings.Fields(l)
		if len(f) < 4 || f[3] != "0A" { // 0A = LISTEN
			continue
		}
		addr, port := parseProcAddr(f[1])
		if port == 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d", addr, port)
		if seen[key] {
			continue
		}
		seen[key] = true
		add("host.listener", key, hostRef+"#tcp:"+key, map[string]any{"address": addr, "port": port, "protocol": "tcp"}, nil)
	}
	return o, nil
}

// parseProcAddr decodes a /proc/net/tcp address ("0100007F:1F90").
func parseProcAddr(s string) (string, int) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0
	}
	port, err := strconv.ParseInt(p, 16, 32)
	if err != nil {
		return "", 0
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return "", 0
	}
	// The kernel prints each 32-bit word in host (little-endian) order.
	ip := make(net.IP, len(b))
	for i := 0; i < len(b); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return ip.String(), int(port)
}
