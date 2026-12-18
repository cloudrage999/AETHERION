package secrets

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OpenBao reads secrets from an OpenBao (or HashiCorp Vault) KV version 2 engine
// (CAP-SEC-014, CAP-INT-047). References look like vault:<mount>/<path>#<field>, for example
// vault:secret/shop/db#password. The token comes from the control plane's environment and is
// never written anywhere else.
type OpenBao struct {
	Addr      string // https://bao.internal:8200
	Token     string
	Namespace string
	Client    *http.Client
}

// ParseVaultRef splits a vault reference into mount, path and field.
func ParseVaultRef(rest string) (mount, path, field string, err error) {
	p, field, ok := strings.Cut(rest, "#")
	if !ok || field == "" {
		return "", "", "", fmt.Errorf("vault reference needs #field")
	}
	mount, path, ok = strings.Cut(strings.Trim(p, "/"), "/")
	if !ok || mount == "" || path == "" || strings.Contains(p, "..") {
		return "", "", "", fmt.Errorf("vault reference must be vault:<mount>/<path>#<field>")
	}
	return mount, path, field, nil
}

// Read returns one field of the latest version of a KV v2 secret.
func (o *OpenBao) Read(ctx context.Context, rest string) (string, error) {
	if o == nil || o.Addr == "" || o.Token == "" {
		return "", fmt.Errorf("vault references need AETHER_OPENBAO_ADDR and AETHER_OPENBAO_TOKEN on the control plane")
	}
	mount, path, field, err := ParseVaultRef(rest)
	if err != nil {
		return "", err
	}
	segs := strings.Split(path, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	u := strings.TrimRight(o.Addr, "/") + "/v1/" + url.PathEscape(mount) + "/data/" + strings.Join(segs, "/")
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", o.Token)
	if o.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", o.Namespace)
	}
	c := o.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("openbao: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == 404:
		return "", fmt.Errorf("openbao: secret %s/%s not found", mount, path)
	case resp.StatusCode == 403:
		return "", fmt.Errorf("openbao: permission denied for %s/%s", mount, path)
	case resp.StatusCode != 200:
		return "", fmt.Errorf("openbao: status %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version   int    `json:"version"`
				Destroyed bool   `json:"destroyed"`
				Deletion  string `json:"deletion_time"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("openbao: unexpected response")
	}
	if out.Data.Metadata.Destroyed || out.Data.Metadata.Deletion != "" {
		return "", fmt.Errorf("openbao: secret %s/%s was deleted", mount, path)
	}
	v, ok := out.Data.Data[field]
	if !ok {
		return "", fmt.Errorf("openbao: field %q not in %s/%s", field, mount, path)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("openbao: field %q is not a string", field)
	}
	return s, nil
}

// Create writes a new KV v2 secret holding one field, refusing to overwrite an existing one
// (check-and-set 0). Used to stage re-issued credentials (CAP-MIG-030).
func (o *OpenBao) Create(ctx context.Context, rest, value string) error {
	if o == nil || o.Addr == "" || o.Token == "" {
		return fmt.Errorf("vault targets need AETHER_OPENBAO_ADDR and AETHER_OPENBAO_TOKEN on the control plane")
	}
	mount, path, field, err := ParseVaultRef(rest)
	if err != nil {
		return err
	}
	segs := strings.Split(path, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	body, _ := json.Marshal(map[string]any{"options": map[string]any{"cas": 0}, "data": map[string]string{field: value}})
	u := strings.TrimRight(o.Addr, "/") + "/v1/" + url.PathEscape(mount) + "/data/" + strings.Join(segs, "/")
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", o.Token)
	req.Header.Set("Content-Type", "application/json")
	if o.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", o.Namespace)
	}
	c := o.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("openbao: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == 200 || resp.StatusCode == 204:
		return nil
	case resp.StatusCode == 400:
		return fmt.Errorf("openbao: %s/%s already exists or the request was refused", mount, path)
	case resp.StatusCode == 403:
		return fmt.Errorf("openbao: permission denied for %s/%s", mount, path)
	default:
		return fmt.Errorf("openbao: status %d", resp.StatusCode)
	}
}
