// Package dockerapi is a small Docker Engine API client for providers: a Unix socket only when
// the connection acknowledges it grants root, otherwise TCP with mutual TLS.
package dockerapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// APIVersion is the Engine API version requested (Docker 25+ supports it).
const APIVersion = "v1.44"

// Client calls the Docker Engine API.
type Client struct {
	base string
	http *http.Client
}

// secret holds TLS client material for tcp endpoints.
type secret struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// New connects to the engine named by the connection's host: a Unix socket (only with
// allow_local_socket) or tcp:// with mutual TLS.
func New(cn provider.Connection) (*Client, error) {
	host := provider.StringParam(cn.Config, "host")
	switch {
	case strings.HasPrefix(host, "unix://"):
		path := strings.TrimPrefix(host, "unix://")
		if !strings.HasPrefix(path, "/") {
			return nil, provider.Permanent("unix socket path must be absolute", nil)
		}
		if !provider.BoolParam(cn.Config, "allow_local_socket", false) {
			return nil, provider.Permanent("the Docker socket grants root on its host; set allow_local_socket to use it", nil)
		}
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
		}}
		return &Client{base: "http://docker/" + APIVersion, http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 120 * time.Second, Transport: tr}}, nil
	case strings.HasPrefix(host, "tcp://"):
		u, err := url.Parse(host)
		if err != nil || u.Host == "" {
			return nil, provider.Permanent("host must be tcp://host:2376", err)
		}
		var s secret
		if err := json.Unmarshal([]byte(cn.Secret), &s); err != nil && cn.Secret != "" {
			return nil, provider.Permanent("secret must be JSON {ca, cert, key}", nil)
		}
		if cn.Secret == "" && cn.Config != nil && !validating(cn) {
			return nil, provider.Permanent("tcp endpoints require mutual TLS ({ca, cert, key} secret); plain tcp is never used", nil)
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if s.CA != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(s.CA)) {
				return nil, provider.Permanent("ca is not PEM", nil)
			}
			cfg.RootCAs = pool
		}
		if s.Cert != "" {
			kp, err := tls.X509KeyPair([]byte(s.Cert), []byte(s.Key))
			if err != nil {
				return nil, provider.Permanent("cert/key invalid", err)
			}
			cfg.Certificates = []tls.Certificate{kp}
		}
		return &Client{base: "https://" + u.Host + "/" + APIVersion, http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 120 * time.Second, Transport: &http.Transport{DialContext: netguard.DialContext, TLSClientConfig: cfg}}}, nil
	}
	return nil, provider.Permanent("host must be unix:///var/run/docker.sock or tcp://host:2376", nil)
}

// validating is true for ValidateConfig calls, which carry no secret.
func validating(cn provider.Connection) bool { return cn.ID == "" }

// Do sends one request; 404 returns (404, nil).
func (c *Client) Do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, provider.WithCode(provider.Transient("docker engine unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return resp.StatusCode, provider.WithCode(provider.Permanent("not authorized", nil), provider.CodeAuth)
	case resp.StatusCode == 404:
		return 404, nil
	case resp.StatusCode == 409:
		return 409, provider.WithCode(provider.Business("conflict: %s", msg(b)), provider.CodeConflict)
	case resp.StatusCode >= 500:
		return resp.StatusCode, provider.Transient("docker engine error: "+msg(b), nil)
	case resp.StatusCode >= 400:
		return resp.StatusCode, provider.Business("docker engine %d: %s", resp.StatusCode, msg(b))
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, provider.Transient("unreadable response", err)
		}
	}
	return resp.StatusCode, nil
}

func msg(b []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &e) == nil && e.Message != "" {
		return e.Message
	}
	return strings.TrimSpace(string(b))
}

// HasImage reports whether the engine has the image locally.
func (c *Client) HasImage(ctx context.Context, image string) (bool, error) {
	code, err := c.Do(ctx, "GET", "/images/"+url.PathEscape(image)+"/json", nil, nil)
	return code == 200, err
}

// Pull pulls an image (name:tag or name@digest).
func (c *Client) Pull(ctx context.Context, image string) error {
	from, tag := image, ""
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") && !strings.Contains(image, "@") {
		from, tag = image[:i], image[i+1:]
	}
	q := url.Values{"fromImage": {from}}
	if tag != "" {
		q.Set("tag", tag)
	}
	_, err := c.Do(ctx, "POST", "/images/create?"+q.Encode(), nil, nil)
	return err
}

// Raw sends a request with a raw body and returns at most limit bytes of the response. It has
// no client-side timeout of its own (the context bounds it), for archives and long waits.
func (c *Client) Raw(ctx context.Context, method, path, contentType string, body io.Reader, limit int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	hc := *c.http
	hc.Timeout = 0
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, provider.WithCode(provider.Transient("docker engine unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp.StatusCode, nil, provider.Transient("docker engine response", err)
	}
	if resp.StatusCode >= 400 {
		if resp.StatusCode >= 500 {
			return resp.StatusCode, nil, provider.Transient("docker engine error: "+msg(b), nil)
		}
		return resp.StatusCode, nil, provider.Business("docker engine %d: %s", resp.StatusCode, msg(b))
	}
	if int64(len(b)) > limit {
		return resp.StatusCode, b[:limit], errTooLarge
	}
	return resp.StatusCode, b, nil
}

// ErrTooLarge is returned by Raw when the response exceeds the limit.
var errTooLarge = provider.Business("response larger than the limit")

// IsTooLarge reports whether err is Raw's size-limit error.
func IsTooLarge(err error) bool { return err == errTooLarge }

// WithAPI returns a client that requests another Engine API version, for the few calls
// that need a newer one (image mounts need v1.48, Docker 28+). Older engines answer 400.
func (c *Client) WithAPI(version string) *Client {
	return &Client{base: strings.TrimSuffix(c.base, APIVersion) + version, http: c.http}
}
