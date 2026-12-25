package egress

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	allow := []string{"api.example.com", "*.pkg.example.org"}
	for h, want := range map[string]bool{"api.example.com": true, "API.example.com.": true, "x.api.example.com": false, "a.pkg.example.org": true,
		"pkg.example.org": false, "10.0.0.1": false, "::1": false, "": false, "evil.com": false} {
		if Allowed(allow, h) != want {
			t.Fatalf("%q: want %v", h, want)
		}
	}
}

func TestGate(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "upstream ok") }))
	defer up.Close()
	upAddr := up.Listener.Addr().String()
	var logs bytes.Buffer
	// Names resolve to the test upstream; the allowlist is checked on the name.
	g := New(Config{Allow: []string{"allowed.test"}, Token: "run-token", Secrets: map[string]string{"db": "s3cr3t"}, Log: &logs,
		Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, upAddr)
		}})
	px := httptest.NewServer(g)
	defer px.Close()
	pu, _ := url.Parse(px.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	get := func(u, tok string) (int, string) {
		req, _ := http.NewRequest("GET", u, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("http://allowed.test/x", ""); code != 200 || body != "upstream ok" {
		t.Fatalf("allowed: %d %s", code, body)
	}
	if code, _ := get("http://denied.test/x", ""); code != 403 {
		t.Fatalf("denied: %d", code)
	}
	if code, _ := get("http://127.0.0.1/x", ""); code != 403 {
		t.Fatalf("ip literal: %d", code)
	}
	if code, body := get("http://aeth-broker/v1/secrets/db", "run-token"); code != 200 || body != "s3cr3t" {
		t.Fatalf("broker: %d %s", code, body)
	}
	if code, _ := get("http://aeth-broker/v1/secrets/db", "wrong"); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	if code, _ := get("http://aeth-broker/v1/secrets/other", "run-token"); code != 404 {
		t.Fatalf("not granted: %d", code)
	}
	l := logs.String()
	if strings.Contains(l, "s3cr3t") || !strings.Contains(l, `"host":"denied.test","allowed":false`) || !strings.Contains(l, `"name":"db","allowed":true`) {
		t.Fatalf("log: %s", l)
	}
}
