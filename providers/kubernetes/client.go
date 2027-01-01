package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// config is the parsed, non-secret connection configuration.
type config struct {
	server     string
	caPEM      string
	serverName string
	namespaces []string // allowlist; empty = every namespace
	cluster    bool     // may change cluster-scoped objects (namespaces)
}

func parseConfig(m map[string]any) (config, error) {
	c := config{server: strings.TrimRight(provider.StringParam(m, "server"), "/"), caPEM: provider.StringParam(m, "ca_cert"),
		serverName: provider.StringParam(m, "tls_server_name"), namespaces: provider.StringListParam(m, "namespaces"),
		cluster: provider.BoolParam(m, "allow_cluster_scoped", false)}
	var errs []error
	u, err := url.Parse(c.server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.User != nil {
		errs = append(errs, errors.New("server must be the API server's https URL (scheme and host only)"))
	}
	if c.caPEM != "" {
		if p := x509.NewCertPool(); !p.AppendCertsFromPEM([]byte(c.caPEM)) {
			errs = append(errs, errors.New("ca_cert must be PEM-encoded certificates"))
		}
	}
	if provider.BoolParam(m, "insecure_skip_tls_verify", false) {
		errs = append(errs, errors.New("insecure_skip_tls_verify is not supported: give the cluster CA in ca_cert"))
	}
	for _, ns := range c.namespaces {
		if !dnsLabel.MatchString(ns) {
			errs = append(errs, fmt.Errorf("namespace %q is not a valid name", ns))
		}
	}
	return c, errors.Join(errs...)
}

func (c config) allowsNamespace(ns string) bool {
	if len(c.namespaces) == 0 {
		return true
	}
	for _, n := range c.namespaces {
		if n == ns {
			return true
		}
	}
	return false
}

// client talks to one API server with a bearer token. It never logs the token.
type client struct {
	cfg   config
	token string
	http  *http.Client
}

func newClient(conn provider.Connection) (*client, error) {
	cfg, err := parseConfig(conn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	if strings.TrimSpace(conn.Secret) == "" {
		return nil, provider.WithCode(provider.Permanent("a bearer token (service account token) is required as the connection secret", nil), provider.CodeAuth)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.serverName}
	if cfg.caPEM != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(cfg.caPEM))
		tc.RootCAs = pool
	}
	tr := &http.Transport{DialContext: netguard.DialContext, TLSClientConfig: tc, Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second}
	return &client{cfg: cfg, token: strings.TrimSpace(conn.Secret), http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Transport: tr, Timeout: 30 * time.Second}}, nil
}

// apiError is a Kubernetes Status response.
type apiError struct {
	Code    int
	Reason  string
	Message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("kubernetes API %d %s: %s", e.Code, e.Reason, e.Message)
}

func isNotFound(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Code == 404
}

// classify maps API failures onto the provider error classes and normalized codes.
func classify(err error) error {
	var ae *apiError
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

func (c *client) do(ctx context.Context, method, path string, body []byte, contentType string) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.server+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aetherion-kubernetes-provider")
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
		var st struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &st)
		if st.Message == "" {
			st.Message = http.StatusText(resp.StatusCode)
		}
		return nil, &apiError{Code: resp.StatusCode, Reason: st.Reason, Message: st.Message}
	}
	return b, nil
}

func (c *client) getJSON(ctx context.Context, path string) (map[string]any, error) {
	b, err := c.do(ctx, "GET", path, nil, "")
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

// maxListPages bounds one list at 500 objects a page.
const maxListPages = 200

func (c *client) list(ctx context.Context, path string) ([]map[string]any, error) {
	var out []map[string]any
	cont := ""
	for page := 0; page < maxListPages; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		p := path + sep + "limit=500"
		if cont != "" {
			p += "&continue=" + url.QueryEscape(cont)
		}
		m, err := c.getJSON(ctx, p)
		if err != nil {
			return nil, err
		}
		items, _ := m["items"].([]any)
		for _, it := range items {
			if o, ok := it.(map[string]any); ok {
				out = append(out, o)
			}
		}
		meta, _ := m["metadata"].(map[string]any)
		cont, _ = meta["continue"].(string)
		if cont == "" {
			return out, nil
		}
	}
	// A partial list would make everything beyond it look deleted.
	return nil, provider.Business("more than %d objects under %s; limit the connection to namespaces", maxListPages*500, path)
}

// apply runs a server-side apply; dryRun asks the API server (with admission) what would result.
func (c *client) apply(ctx context.Context, k kindInfo, ns, name string, obj map[string]any, dryRun bool) (map[string]any, error) {
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	q := "?fieldManager=" + FieldManager
	if dryRun {
		q += "&dryRun=All"
	}
	b, err := c.do(ctx, "PATCH", k.path(ns, name)+q, body, "application/apply-patch+yaml")
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}
