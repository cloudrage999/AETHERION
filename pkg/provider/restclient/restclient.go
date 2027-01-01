// Package restclient is a small JSON-over-HTTP client for provider authors. It validates the
// base URL, sends basic or bearer authentication, bounds response sizes, and maps HTTP
// failures onto the provider error taxonomy (auth, rate limit, transient, business).
package restclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Client talks to one HTTP API.
type Client struct {
	Base        string
	User, Pass  string // basic auth when User is set
	Bearer      string // bearer token when set
	Header      map[string]string
	HTTP        *http.Client
	MaxResponse int64
}

// New validates base (http or https, no credentials or query) and returns a client. Plain
// http is refused unless allowHTTP is set, so secrets do not travel unencrypted by accident.
func New(base string, allowHTTP bool) (*Client, error) {
	base = strings.TrimRight(base, "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, provider.Permanent("url must be an http(s) base URL without credentials", err)
	}
	if u.Scheme == "http" && !allowHTTP {
		return nil, provider.Permanent("plain http needs allow_http (credentials would travel unencrypted)", nil)
	}
	return &Client{Base: base, MaxResponse: 16 << 20, HTTP: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}}}, nil
}

// Do sends body (JSON-encoded unless it is []byte) and decodes a JSON response into out. It
// returns the status code; 404 is returned without an error so callers can treat absence.
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) (int, error) {
	code, b, err := c.Raw(ctx, method, path, body, "application/json")
	if err != nil || code == 404 {
		return code, err
	}
	if out != nil && len(bytes.TrimSpace(b)) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return code, provider.Transient("unreadable response", err)
		}
	}
	return code, nil
}

// Raw is Do without decoding; ctype sets the request Content-Type.
func (c *Client) Raw(ctx context.Context, method, path string, body any, ctype string) (int, []byte, error) {
	code, _, b, err := c.Full(ctx, method, path, body, ctype)
	return code, b, err
}

// Full is Raw that also returns the response headers.
func (c *Client) Full(ctx context.Context, method, path string, body any, ctype string) (int, http.Header, []byte, error) {
	var rd io.Reader
	switch v := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return 0, nil, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range c.Header {
		req.Header.Set(k, v)
	}
	switch {
	case c.Bearer != "":
		req.Header.Set("Authorization", "Bearer "+c.Bearer)
	case c.User != "":
		req.SetBasicAuth(c.User, c.Pass)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, nil, provider.WithCode(provider.Transient("API unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxResponse+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, provider.Transient("the response broke off", err)
	}
	if int64(len(b)) > c.MaxResponse {
		if resp.StatusCode < 300 {
			return resp.StatusCode, resp.Header, nil, provider.Business("the response is larger than %d bytes", c.MaxResponse)
		}
		b = b[:c.MaxResponse]
	}
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return resp.StatusCode, resp.Header, b, provider.WithCode(provider.Permanent("the API refused the credentials", nil), provider.CodeAuth)
	case resp.StatusCode == 404:
		return 404, resp.Header, b, nil
	case resp.StatusCode == 429:
		return 429, resp.Header, b, provider.RateLimited("rate limited", 10*time.Second, nil)
	case resp.StatusCode >= 500:
		return resp.StatusCode, resp.Header, b, provider.Transient(fmt.Sprintf("API error %d", resp.StatusCode), nil)
	case resp.StatusCode >= 400:
		return resp.StatusCode, resp.Header, b, provider.Business("API %d: %s", resp.StatusCode, snippet(b))
	}
	return resp.StatusCode, resp.Header, b, nil
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

// TLS trusts caPEM (when set) instead of the system roots and checks serverName (when set)
// instead of the URL's host, for servers with private or self-signed certificates such as
// hypervisor managers. Verification is never turned off.
func (c *Client) TLS(caPEM, serverName string) error {
	if caPEM == "" && serverName == "" {
		return nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if caPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return provider.Permanent("ca_cert is not a PEM certificate", nil)
		}
		cfg.RootCAs = pool
	}
	if t, ok := c.HTTP.Transport.(*http.Transport); ok {
		t.TLSClientConfig = cfg
	}
	return nil
}
