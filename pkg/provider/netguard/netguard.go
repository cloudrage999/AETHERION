// Package netguard is the execution plane's egress control (CAP-SEC-018). A worker installs
// one process-wide Policy; provider HTTP clients and drivers dial through DialContext (or set
// Control on their net.Dialer), so the check runs on the address actually being connected
// to, after DNS resolution, which a hostname check before the dial cannot guarantee.
//
// With no policy installed nothing is refused; the control plane, tests and tools stay
// unaffected. aeth-worker always installs one, refusing cloud metadata and link-local
// addresses by default.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Policy decides which addresses execution may connect to:
//  1. an address in Deny is refused;
//  2. if Allow is not empty, only addresses in Allow are permitted;
//  3. otherwise anything outside DefaultDeny is permitted.
type Policy struct {
	Allow []netip.Prefix
	Deny  []netip.Prefix
}

// DefaultDeny covers addresses that execution never needs and that are classic SSRF
// targets: cloud instance metadata, link-local, "this network", and multicast.
var DefaultDeny = mustPrefixes("169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128", "100.100.100.200/32", "0.0.0.0/8", "::/128", "224.0.0.0/4", "ff00::/8")

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// ParsePrefixes parses a comma-separated list of CIDRs or single addresses.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address or CIDR", f)
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func in(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Refused is returned for a connection the policy does not permit.
type Refused struct{ Addr, Reason string }

func (e *Refused) Error() string { return "egress to " + e.Addr + " refused: " + e.Reason }

// Check reports whether ip may be connected to. A nil policy allows everything.
func (p *Policy) Check(a netip.Addr) error {
	if p == nil {
		return nil
	}
	a = a.Unmap()
	switch {
	case in(p.Deny, a):
		return &Refused{a.String(), "denied by the egress policy"}
	case len(p.Allow) > 0 && !in(p.Allow, a):
		return &Refused{a.String(), "not in the worker egress allowlist (AETHER_WORKER_EGRESS_ALLOW)"}
	case len(p.Allow) == 0 && in(DefaultDeny, a):
		return &Refused{a.String(), "metadata, link-local and multicast addresses are blocked by default"}
	}
	return nil
}

var current atomic.Pointer[Policy]

// Install sets the process-wide policy; nil removes it.
func Install(p *Policy) { current.Store(p) }

// Current returns the installed policy, or nil.
func Current() *Policy { return current.Load() }

// Control is a net.Dialer Control hook enforcing the installed policy on the resolved
// address of every TCP and UDP connection. Unix sockets are not network egress.
func Control(network, address string, c syscall.RawConn) error {
	return Current().Control(network, address, c)
}

// Control enforces this policy from a net.Dialer.
func (p *Policy) Control(network, address string, _ syscall.RawConn) error {
	if p == nil || strings.HasPrefix(network, "unix") {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &Refused{address, "unparseable address"}
	}
	return p.Check(ap.Addr())
}

// Dialer returns a net.Dialer with the policy hook and the given timeout.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: Control}
}

// DialContext dials through the policy; use it as http.Transport.DialContext.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return Dialer(30*time.Second).DialContext(ctx, network, addr)
}

// DialContext dials through this policy rather than the installed one; for clients outside
// the worker, such as the control plane's calls to a customer key service.
func (p *Policy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 15 * time.Second, Control: p.Control}).DialContext(ctx, network, addr)
}

// IsRefused reports whether err (or an error it wraps) is a policy refusal.
func IsRefused(err error) bool {
	var r *Refused
	return errors.As(err, &r)
}

// Hosts extracts the network hosts named by a connection configuration: URLs, host[:port]
// strings and lists of them under the usual endpoint keys.
func Hosts(cfg map[string]any) []string {
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err != nil || u.Scheme == "unix" || u.Scheme == "npipe" || u.Hostname() == "" {
				return
			}
			out = append(out, u.Hostname())
			return
		}
		if h, _, err := net.SplitHostPort(v); err == nil {
			out = append(out, h)
			return
		}
		out = append(out, strings.Trim(v, "[]"))
	}
	for _, k := range []string{"host", "hosts", "url", "server", "endpoint", "address", "addr", "brokers", "service_url", "admin_url"} {
		switch v := cfg[k].(type) {
		case string:
			for _, s := range strings.Split(v, ",") {
				add(s)
			}
		case []any:
			for _, s := range v {
				if str, ok := s.(string); ok {
					add(str)
				}
			}
		case []string:
			for _, s := range v {
				add(s)
			}
		}
	}
	return out
}

// Preflight resolves every host a connection names and checks each address, so a job
// aimed at a refused destination fails before any provider code runs, with a clear
// reason, even for drivers that cannot take a dial hook. A host that does not resolve
// here is left to the dial (and, behind an HTTP proxy, to the proxy).
func (p *Policy) Preflight(ctx context.Context, cfg map[string]any) error {
	if p == nil {
		return nil
	}
	for _, h := range Hosts(cfg) {
		if a, err := netip.ParseAddr(h); err == nil {
			if err := p.Check(a); err != nil {
				return err
			}
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", h)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if err := p.Check(a); err != nil {
				return fmt.Errorf("%s: %w", h, err)
			}
		}
	}
	return nil
}
