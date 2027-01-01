// Package kubeapi is a small Kubernetes REST client for providers that manage software running
// on Kubernetes through its custom resources (Velero, Crossplane, Tekton, Chaos Mesh, Litmus,
// workload migration). It speaks JSON to the API server with a bearer token, verifies the
// server certificate against a configured CA, never logs the token, and maps API failures onto
// provider error classes. It does not depend on client-go, so these providers stay small.
package kubeapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// ConfigParams are the connection parameters every kubeapi-based provider accepts.
var ConfigParams = []provider.ParamSpec{
	{Name: "server", Type: "string", Required: true, Description: "API server https URL"},
	{Name: "ca_cert", Type: "string", Description: "PEM CA bundle of the API server"},
	{Name: "tls_server_name", Type: "string", Description: "Certificate name when it differs from the URL host"},
	{Name: "namespaces", Type: "string_list", Description: "Namespaces this connection may act in; empty is every namespace"},
}

// SecretHint is the shared description of the connection secret.
const SecretHint = "A service account token with rights on the resources named in the provider's limitations, stored as a secret reference."

// Config is a parsed connection configuration.
type Config struct {
	Server, CAPEM, ServerName string
	Namespaces                []string
}

// ParseConfig validates a connection configuration.
func ParseConfig(m map[string]any) (Config, error) {
	c := Config{Server: strings.TrimRight(provider.StringParam(m, "server"), "/"), CAPEM: provider.StringParam(m, "ca_cert"),
		ServerName: provider.StringParam(m, "tls_server_name"), Namespaces: provider.StringListParam(m, "namespaces")}
	var errs []error
	u, err := url.Parse(c.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.User != nil {
		errs = append(errs, errors.New("server must be the API server's https URL (scheme and host only)"))
	}
	if c.CAPEM != "" {
		if p := x509.NewCertPool(); !p.AppendCertsFromPEM([]byte(c.CAPEM)) {
			errs = append(errs, errors.New("ca_cert must be PEM-encoded certificates"))
		}
	}
	if provider.BoolParam(m, "insecure_skip_tls_verify", false) {
		errs = append(errs, errors.New("insecure_skip_tls_verify is not supported: give the cluster CA in ca_cert"))
	}
	return c, errors.Join(errs...)
}

// Allows reports whether the connection may act in a namespace.
func (c Config) Allows(ns string) bool {
	if len(c.Namespaces) == 0 {
		return true
	}
	for _, n := range c.Namespaces {
		if n == ns {
			return true
		}
	}
	return false
}

// Client talks to one API server.
type Client struct {
	Cfg   Config
	token string
	http  *http.Client
	agent string
}

// New returns a client for a connection; agent names the provider in the User-Agent.
func New(conn provider.Connection, agent string) (*Client, error) {
	cfg, err := ParseConfig(conn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	if strings.TrimSpace(conn.Secret) == "" {
		return nil, provider.WithCode(provider.Permanent("a bearer token (service account token) is required as the connection secret", nil), provider.CodeAuth)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if cfg.CAPEM != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(cfg.CAPEM))
		tc.RootCAs = pool
	}
	tr := &http.Transport{DialContext: netguard.DialContext, TLSClientConfig: tc, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second}
	return &Client{Cfg: cfg, token: strings.TrimSpace(conn.Secret), http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Transport: tr, Timeout: 30 * time.Second}, agent: agent}, nil
}

// APIError is a Kubernetes Status response.
type APIError struct {
	Code            int
	Reason, Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("kubernetes API %d %s: %s", e.Code, e.Reason, e.Message)
}

// IsNotFound reports a 404.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code == 404
}

// Classify maps API failures onto provider error classes.
func Classify(err error) error {
	var ae *APIError
	if !errors.As(err, &ae) {
		return provider.Transient("kubernetes API unreachable", err)
	}
	switch {
	case ae.Code == 401 || ae.Code == 403:
		return provider.WithCode(provider.Permanent("the token is not allowed to do this", err), provider.CodeAuth)
	case ae.Code == 404:
		return provider.WithCode(provider.Business("%s", ae.Message), provider.CodeNotFound)
	case ae.Code == 409:
		return provider.WithCode(provider.Business("%s", ae.Message), provider.CodeConflict)
	case ae.Code == 422 || ae.Code == 400:
		return provider.Business("the API server rejected the object: %s", ae.Message)
	case ae.Code == 429:
		return provider.RateLimited("kubernetes API rate limited", 5*time.Second, err)
	}
	return provider.Transient("kubernetes API error", err)
}

// Do sends one request and returns the body of a 2xx answer.
func (c *Client) Do(ctx context.Context, method, path string, body any, contentType string) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, ok := body.([]byte)
		if !ok {
			var err error
			if b, err = json.Marshal(body); err != nil {
				return nil, err
			}
		}
		rd = bytes.NewReader(b)
		if contentType == "" {
			contentType = "application/json"
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Cfg.Server+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aetherion-"+c.agent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var st struct{ Reason, Message string }
		_ = json.Unmarshal(b, &st)
		if st.Message == "" {
			st.Message = http.StatusText(resp.StatusCode)
		}
		return nil, &APIError{Code: resp.StatusCode, Reason: st.Reason, Message: st.Message}
	}
	return b, nil
}

// Get reads one object; a missing object is (nil, nil).
func (c *Client) Get(ctx context.Context, path string) (map[string]any, error) {
	b, err := c.Do(ctx, "GET", path, nil, "")
	if IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// List reads every item of a collection, following continue tokens (at most 25,000 items).
func (c *Client) List(ctx context.Context, path string) ([]map[string]any, error) {
	var out []map[string]any
	cont := ""
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 0; page < 50; page++ {
		p := path + sep + "limit=500"
		if cont != "" {
			p += "&continue=" + url.QueryEscape(cont)
		}
		b, err := c.Do(ctx, "GET", p, nil, "")
		if err != nil {
			return nil, err
		}
		var m struct {
			Items    []map[string]any `json:"items"`
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		out = append(out, m.Items...)
		if cont = m.Metadata.Continue; cont == "" {
			break
		}
	}
	return out, nil
}

// Create posts an object to a collection; dryRun asks the API server what would happen.
func (c *Client) Create(ctx context.Context, collection string, obj map[string]any, dryRun bool) (map[string]any, error) {
	q := ""
	if dryRun {
		q = "?dryRun=All"
	}
	b, err := c.Do(ctx, "POST", collection+q, obj, "")
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// MergePatch applies a JSON merge patch to an object (or its status subresource with "/status").
func (c *Client) MergePatch(ctx context.Context, path string, patch map[string]any) (map[string]any, error) {
	b, err := c.Do(ctx, "PATCH", path, patch, "application/merge-patch+json")
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// Delete removes an object; a missing object is not an error.
func (c *Client) Delete(ctx context.Context, path string) error {
	_, err := c.Do(ctx, "DELETE", path, map[string]any{"propagationPolicy": "Background"}, "")
	if IsNotFound(err) {
		return nil
	}
	return err
}

// Served reports whether the API server serves a group/version (for example velero.io/v1),
// which tells whether the operator's CRDs are installed.
func (c *Client) Served(ctx context.Context, groupVersion string) (bool, error) {
	_, err := c.Do(ctx, "GET", "/apis/"+groupVersion, nil, "")
	if IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

// Path builds a namespaced custom resource path: /apis/{gv}/namespaces/{ns}/{plural}[/{name}].
func Path(groupVersion, ns, plural, name string) string {
	p := "/apis/" + groupVersion
	if ns != "" {
		p += "/namespaces/" + url.PathEscape(ns)
	}
	p += "/" + plural
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p
}

// Str reads a nested string field, such as Str(obj, "status", "phase").
func Str(m map[string]any, keys ...string) string {
	v := Field(m, keys...)
	s, _ := v.(string)
	return s
}

// Field reads a nested field.
func Field(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

// Int reads a nested number.
func Int(m map[string]any, keys ...string) int {
	f, _ := Field(m, keys...).(float64)
	return int(f)
}
