package netguard_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

func pol(t *testing.T, allow, deny string) *netguard.Policy {
	a, err := netguard.ParsePrefixes(allow)
	if err != nil {
		t.Fatal(err)
	}
	d, err := netguard.ParsePrefixes(deny)
	if err != nil {
		t.Fatal(err)
	}
	return &netguard.Policy{Allow: a, Deny: d}
}

func TestPolicy(t *testing.T) {
	cases := []struct {
		allow, deny, addr string
		ok                bool
	}{
		{"", "", "10.1.2.3", true},
		{"", "", "169.254.169.254", false}, // instance metadata
		{"", "", "fd00:ec2::254", false},
		{"", "", "::ffff:169.254.169.254", false}, // mapped form
		{"", "", "224.0.0.1", false},
		{"", "10.0.0.0/8", "10.1.2.3", false},
		{"10.0.0.0/8", "", "10.1.2.3", true},
		{"10.0.0.0/8", "", "192.168.1.1", false},
		{"10.0.0.0/8", "10.9.0.0/16", "10.9.0.1", false}, // deny wins
		{"169.254.10.0/24", "", "169.254.10.5", true},    // explicit allow overrides the default
		{"127.0.0.1", "", "127.0.0.1", true},
	}
	for _, c := range cases {
		err := pol(t, c.allow, c.deny).Check(netip.MustParseAddr(c.addr))
		if (err == nil) != c.ok {
			t.Errorf("allow=%q deny=%q %s: %v", c.allow, c.deny, c.addr, err)
		}
	}
	if _, err := netguard.ParsePrefixes("10.0.0.0/33"); err == nil {
		t.Fatal("bad CIDR accepted")
	}
}

func TestHosts(t *testing.T) {
	got := netguard.Hosts(map[string]any{"host": "db.internal", "url": "https://grafana.example:3000/x", "brokers": []any{"k1:9092", "[::1]:9093"},
		"server": "unix:///var/run/docker.sock", "endpoint": "10.0.0.5:9000", "ignored": "evil.example"})
	want := []string{"db.internal", "grafana.example", "10.0.0.5", "k1", "::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts: %v", got)
	}
}

// The check runs on the address actually dialed: a name that resolves to a refused address
// is refused at connect time, and providers see a permanent egress_denied error.
func TestDialEnforcement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c, err := restclient.New("http://localhost:"+port, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Do(ctx, "GET", "/", nil, nil); err != nil {
		t.Fatalf("no policy: %v", err)
	}
	// Policies are installed at worker start, before any connection exists; a fresh client
	// stands in for that here (the previous one holds a pooled connection).
	netguard.Install(pol(t, "10.0.0.0/8", ""))
	defer netguard.Install(nil)
	c, _ = restclient.New("http://localhost:"+port, true)
	_, err = c.Do(ctx, "GET", "/", nil, nil)
	if !netguard.IsRefused(err) {
		t.Fatalf("loopback not refused at dial: %v", err)
	}
	if n := provider.Normalize(provider.Transient("unreachable", err)); n.Code != provider.CodeEgressDenied || n.Class != provider.ClassPermanent {
		t.Fatalf("normalized: %+v", n)
	}
	// Preflight resolves names too.
	if err := netguard.Current().Preflight(ctx, map[string]any{"url": "http://localhost:" + port}); !netguard.IsRefused(err) {
		t.Fatalf("preflight: %v", err)
	}
	if err := netguard.Current().Preflight(ctx, map[string]any{"host": "10.2.3.4"}); err != nil {
		t.Fatalf("preflight allowed: %v", err)
	}
	netguard.Install(pol(t, "127.0.0.0/8,::1", ""))
	c, _ = restclient.New("http://localhost:"+port, true)
	if _, err := c.Do(ctx, "GET", "/", nil, nil); err != nil {
		t.Fatalf("allowed loopback: %v", err)
	}
}
