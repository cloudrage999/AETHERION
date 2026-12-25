// Package egress is the egress gate and secret broker of a sandboxed agent run
// (CAP-AIF-009). The worker image runs it as the only member of the agent's internal
// (route-less) network that can reach anything else. It is an HTTP proxy that:
//
//   - tunnels CONNECT and forwards plain HTTP only to hosts on the run's allowlist (exact
//     names or *.domain), refusing everything else with 403;
//   - refuses IP literals, so the allowlist cannot be sidestepped by address, and dials
//     through a guard that refuses loopback, link-local and cloud metadata addresses;
//   - serves the secret broker at http://aeth-broker/v1/secrets/{name}: a value is returned
//     only with the run's bearer token and only for a secret granted to the run.
//
// Every decision is written to the log as one JSON line (host or secret name, allowed or
// not), never a secret value.
package egress

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BrokerHost is the name the agent uses to reach the secret broker through the proxy.
const BrokerHost = "aeth-broker"

// Config configures one gate.
type Config struct {
	Allow   []string          // host names or *.domain
	Token   string            // the run's broker token
	Secrets map[string]string // granted secrets by name
	Log     io.Writer
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Event is one logged decision.
type Event struct {
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"` // egress | secret
	Host    string    `json:"host,omitempty"`
	Name    string    `json:"name,omitempty"`
	Allowed bool      `json:"allowed"`
	Reason  string    `json:"reason,omitempty"`
}

// NoLoopback wraps a dialer: it resolves the host itself and refuses names that resolve to
// a loopback address, so an allowlisted name cannot point the gate back at itself. (A
// socket-level deny of 127.0.0.0/8 would also block the container's own DNS resolver.)
func NoLoopback(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		var last error
		for _, ip := range ips {
			if ip.IsLoopback() || ip.IsUnspecified() {
				last = errors.New("refused: " + host + " resolves to a loopback address")
				continue
			}
			c, err := dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		if last == nil {
			last = errors.New("no address for " + host)
		}
		return nil, last
	}
}

// Gate is the proxy handler.
type Gate struct {
	cfg Config
	mu  sync.Mutex
}

// New returns a gate.
func New(cfg Config) *Gate {
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		cfg.Dial = d.DialContext
	}
	return &Gate{cfg: cfg}
}

func (g *Gate) log(e Event) {
	e.Time = time.Now().UTC()
	b, _ := json.Marshal(e)
	g.mu.Lock()
	defer g.mu.Unlock()
	_, _ = g.cfg.Log.Write(append(b, '\n'))
}

// Allowed reports whether host (no port) is on the allowlist.
func Allowed(allow []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	for _, a := range allow {
		a = strings.ToLower(a)
		if suf, ok := strings.CutPrefix(a, "*."); ok {
			if strings.HasSuffix(host, "."+suf) {
				return true
			}
		} else if host == a {
			return true
		}
	}
	return false
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// ServeHTTP proxies or answers the broker.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	if r.Method != http.MethodConnect && strings.EqualFold(host, BrokerHost) {
		g.broker(w, r)
		return
	}
	if !Allowed(g.cfg.Allow, host) {
		g.log(Event{Kind: "egress", Host: host, Allowed: false, Reason: "not on the allowlist"})
		http.Error(w, "egress to "+host+" is not allowed for this run", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		g.tunnel(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "proxy requests need an absolute http URL", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	tr := &http.Transport{DialContext: g.cfg.Dial, Proxy: nil, ResponseHeaderTimeout: 60 * time.Second}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(out)
	if err != nil {
		g.log(Event{Kind: "egress", Host: host, Allowed: false, Reason: "upstream: " + err.Error()})
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	g.log(Event{Kind: "egress", Host: host, Allowed: true})
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (g *Gate) tunnel(w http.ResponseWriter, r *http.Request) {
	addr := r.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	up, err := g.cfg.Dial(r.Context(), "tcp", addr)
	if err != nil {
		g.log(Event{Kind: "egress", Host: hostOnly(addr), Allowed: false, Reason: "dial: " + err.Error()})
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "tunnels unsupported", http.StatusInternalServerError)
		return
	}
	g.log(Event{Kind: "egress", Host: hostOnly(addr), Allowed: true})
	w.WriteHeader(http.StatusOK)
	c, buf, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	go func() {
		defer up.Close()
		defer c.Close()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, buf); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
	}()
}

func (g *Gate) broker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name, ok := strings.CutPrefix(r.URL.Path, "/v1/secrets/")
	if !ok || name == "" || strings.Contains(name, "/") || r.Method != http.MethodGet {
		http.Error(w, "GET /v1/secrets/{name}", http.StatusNotFound)
		return
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if g.cfg.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(g.cfg.Token)) != 1 {
		g.log(Event{Kind: "secret", Name: name, Allowed: false, Reason: "bad token"})
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	v, ok := g.cfg.Secrets[name]
	if !ok {
		g.log(Event{Kind: "secret", Name: name, Allowed: false, Reason: "not granted to this run"})
		http.Error(w, "secret not granted to this run", http.StatusNotFound)
		return
	}
	g.log(Event{Kind: "secret", Name: name, Allowed: true})
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, v)
}

// ReadyLine is printed on stderr by the gate once it is listening.
const ReadyLine = "aetherion egress gate listening"
