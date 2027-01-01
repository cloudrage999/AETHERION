package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// Private covers addresses that belong to the operator's own network rather than the public
// internet, including the IPv6 forms that carry an IPv4 address inside them.
var Private = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15",
	"::1/128", "fc00::/7", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16")

// PublicOnly refuses private addresses on top of DefaultDeny.
func PublicOnly() *Policy { return &Policy{Deny: Private} }

// IsPrivate reports whether ip is refused by PublicOnly.
func IsPrivate(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return !ok || PublicOnly().Check(a) != nil
}

// SameHostRedirect is an http.Client CheckRedirect for requests that carry a credential. Go
// drops only Authorization and Cookie when a redirect leaves the host; a token in any other
// header, and the body of a 307 or 308, would follow. It allows a redirect on the same host,
// with the same port or an upgrade to https, and refuses everything else.
func SameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	from, to := via[0].URL, req.URL
	upgrade := from.Scheme == "http" && to.Scheme == "https"
	if from.Hostname() != to.Hostname() || (from.Scheme != to.Scheme && !upgrade) || (port(from) != port(to) && !upgrade) {
		return errors.New("refusing a redirect from " + from.Scheme + "://" + from.Host + " to " + to.Scheme + "://" + to.Host + ": credentials would follow it; set the final address instead")
	}
	return nil
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// Client is an HTTP client for control-plane calls to an address an organization supplied. It
// enforces p on the address actually connected to, so a DNS answer that changes after the
// URL was checked does not help, and follows redirects only on the same host. Behind an HTTP
// proxy the proxy itself may be private; the destination is then the proxy's to police.
func (p *Policy) Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: SameHostRedirect, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if isProxy(addr) {
				return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
			}
			return p.DialContext(ctx, network, addr)
		}}}
}

func isProxy(addr string) bool {
	for _, scheme := range []string{"https", "http"} {
		u, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: scheme, Host: "proxy-probe.invalid"}})
		if err == nil && u != nil && net.JoinHostPort(u.Hostname(), port(u)) == addr {
			return true
		}
	}
	return false
}
