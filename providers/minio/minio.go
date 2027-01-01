// Package minio is the first-party provider for MinIO's admin API (CAP-INT-059): access policies,
// their attachment to users and groups, user status and bucket quotas, with server, user, group
// and policy discovery. Buckets themselves are the s3 provider's job (MinIO speaks S3). Requests
// are signed with Signature Version 4; bodies the admin API encrypts (user lists, policy
// associations) are encrypted with the caller's secret key exactly as MinIO's own client does.
// It never creates users or access keys, so no credential is ever generated or returned.
package minio

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"github.com/aetherion/aetherion/pkg/provider/sigv4"
)

// Name is the provider identifier.
const Name = "minio"

// Provider implements provider.Provider for MinIO.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

// builtinPolicies ship with MinIO and are never changed or deleted.
var builtinPolicies = map[string]bool{"readwrite": true, "readonly": true, "writeonly": true, "diagnostics": true, "consoleAdmin": true}

var (
	policyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	userRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@=,+-]{2,127}$`)
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

type client struct {
	base          *url.URL
	prefix        string
	region        string
	creds         sigv4.Credentials
	http          *http.Client
	allowRootLike bool
}

func newClient(cn provider.Connection) (*client, error) {
	ep := strings.TrimRight(provider.StringParam(cn.Config, "endpoint"), "/")
	u, err := url.Parse(ep)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, provider.Permanent("endpoint must be the MinIO server's http(s) URL without a path, such as https://minio.example:9000", err)
	}
	if u.Scheme == "http" && !provider.BoolParam(cn.Config, "allow_http", false) {
		return nil, provider.Permanent("endpoint is http; the admin API carries credentials, so set allow_http only for a test server", nil)
	}
	ver := provider.StringParam(cn.Config, "admin_api_version")
	if ver == "" {
		ver = "v3"
	}
	if ver != "v3" && ver != "v4" {
		return nil, provider.Permanent("admin_api_version must be v3 (MinIO community releases) or v4 (AIStor)", nil)
	}
	region := provider.StringParam(cn.Config, "region")
	if region == "" {
		region = "us-east-1"
	}
	tcfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: provider.StringParam(cn.Config, "tls_server_name")}
	if ca := provider.StringParam(cn.Config, "ca_cert"); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, provider.Permanent("ca_cert is not a PEM certificate", nil)
		}
		tcfg.RootCAs = pool
	}
	c := &client{base: u, prefix: "/minio/admin/" + ver, region: region,
		http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext, TLSClientConfig: tcfg}}}
	var s struct {
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := json.Unmarshal([]byte(cn.Secret), &s); err != nil || s.AccessKey == "" || s.SecretKey == "" {
		return nil, provider.WithCode(provider.Permanent(`the secret must be {"access_key": ..., "secret_key": ...} of an account with admin rights`, nil), provider.CodeAuth)
	}
	c.creds = sigv4.Credentials{AccessKey: s.AccessKey, SecretKey: s.SecretKey}
	return c, nil
}

// adminError is the admin API's JSON error.
type adminError struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

// call sends one signed admin request. body is sent as is (already encrypted when needed); a 404
// with a "no such" code returns (404, nil) so callers can treat absence as data.
func (c *client) call(ctx context.Context, method, path string, q url.Values, body []byte, ctype string) (int, []byte, error) {
	u := *c.base
	u.Path = c.prefix + path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	sigv4.Sign(req, body, c.creds, c.region, "s3", time.Now())
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, provider.WithCode(provider.Transient("MinIO unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode < 300 {
		return resp.StatusCode, b, nil
	}
	var e adminError
	_ = json.Unmarshal(b, &e)
	switch {
	case resp.StatusCode == 403 || e.Code == "InvalidAccessKeyId" || e.Code == "SignatureDoesNotMatch" || e.Code == "AccessDenied":
		return resp.StatusCode, nil, provider.WithCode(provider.Permanent("MinIO refused the credentials or the account lacks admin rights: "+e.Code, nil), provider.CodeAuth)
	case resp.StatusCode == 404 || strings.HasPrefix(e.Code, "XMinioAdminNoSuch") || e.Code == "NoSuchBucket":
		return 404, b, nil
	case resp.StatusCode >= 500:
		return resp.StatusCode, nil, provider.WithCode(provider.Transient("MinIO error "+e.Code+": "+e.Message, nil), provider.CodeUnavailable)
	}
	return resp.StatusCode, b, provider.Business("MinIO %d %s: %s", resp.StatusCode, e.Code, e.Message)
}

func (c *client) getJSON(ctx context.Context, path string, q url.Values, out any) (bool, error) {
	code, b, err := c.call(ctx, "GET", path, q, nil, "")
	if err != nil || code == 404 {
		return false, err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return false, provider.Transient("unreadable MinIO response for "+path, err)
	}
	return true, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	pol := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Policy name"}
	assoc := []provider.ParamSpec{{Name: "policy", Type: "string", Required: true}, {Name: "user", Type: "string", Description: "User access key (one of user or group)"},
		{Name: "group", Type: "string", Description: "Group name (one of user or group)"}}
	return provider.Capabilities{
		Name: Name, DisplayName: "MinIO", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"admin API v3, simulated server (request formats checked against madmin-go v4.11.1); MinIO RELEASE.2025-04-22T22-12-26Z in CI, not yet observed"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "endpoint", Type: "string", Required: true}, {Name: "region", Type: "string", Default: "us-east-1"},
			{Name: "admin_api_version", Type: "string", Default: "v3", Enum: []string{"v3", "v4"}}, {Name: "ca_cert", Type: "string"},
			{Name: "tls_server_name", Type: "string"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: `{"access_key": ..., "secret_key": ...} of an account with admin rights (the root account, or a user with an admin policy), stored as a secret reference.`,
		Operations: []provider.OperationSpec{
			{Name: "minio.put_policy", Title: "Create or update an access policy", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Writes an IAM-style policy document. The plan records the previous document; MinIO's built-in policies are refused.",
				Rollback:    "minio.put_policy with the previous document from the plan, or minio.delete_policy for a new one",
				Undo:        []provider.Undo{{Operation: "minio.put_policy", Params: map[string]any{"name": "$param:name", "policy": "$fact:previous_policy"}}, {Operation: "minio.delete_policy", Params: map[string]any{"name": "$param:name"}, When: map[string]any{"$fact:previous_policy": nil}}},
				Params:      []provider.ParamSpec{pol, {Name: "policy", Type: "object", Required: true, Description: "Policy document with Version and Statement"}}},
			{Name: "minio.delete_policy", Title: "Delete an unattached policy", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a policy no user or group uses. Built-in policies are refused.", Rollback: "minio.put_policy with the document recorded in the plan",
				Undo:   provider.UndoBy("minio.put_policy", "name", "policy=$fact:previous_policy"),
				Params: []provider.ParamSpec{pol}},
			{Name: "minio.attach_policy", Title: "Attach a policy to a user or group", Support: provider.Supported, BaseRisk: "high", Idempotent: true, PlanExact: true,
				Description: "Grants access: attaching consoleAdmin or a policy allowing admin:* is flagged in the plan.", Rollback: "minio.detach_policy",
				Undo: provider.UndoBy("minio.detach_policy", "policy", "user=$?param:user", "group=$?param:group"), Params: assoc},
			{Name: "minio.detach_policy", Title: "Detach a policy from a user or group", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Removes access granted by the policy.", Rollback: "minio.attach_policy",
				Undo: provider.UndoBy("minio.attach_policy", "policy", "user=$?param:user", "group=$?param:group"), Params: assoc},
			{Name: "minio.set_user_status", Title: "Enable or disable a user", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Disabling stops the user's access keys from signing requests. The connection's own account is refused.",
				Rollback:    "minio.set_user_status with the previous status from the plan",
				Undo:        provider.UndoBy("minio.set_user_status", "user", "status=$fact:previous_status"),
				Params:      []provider.ParamSpec{{Name: "user", Type: "string", Required: true}, {Name: "status", Type: "string", Required: true, Enum: []string{"enabled", "disabled"}}}},
			{Name: "minio.set_bucket_quota", Title: "Set or clear a bucket's hard quota", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "A hard quota makes writes fail once the bucket holds that many bytes; 0 clears it. The plan warns when the bucket already holds more.",
				Rollback:    "minio.set_bucket_quota with the previous quota from the plan",
				Undo:        provider.UndoBy("minio.set_bucket_quota", "bucket", "quota_bytes=$fact:previous_quota_bytes"),
				Params:      []provider.ParamSpec{{Name: "bucket", Type: "string", Required: true}, {Name: "quota_bytes", Type: "int", Required: true}}},
		},
		Limitations: []string{"Users, access keys and service accounts are discovered but never created, so no credential is generated.",
			"Groups are discovered; their membership is not changed. LDAP and OpenID policy mappings are not managed.",
			"Site replication, tiering, lifecycle, KMS and healing are not managed.",
			"Built against MinIO's admin API v3 as madmin-go documents it and tested against a simulated server; a real MinIO run happens in CI and has not been observed passing."},
		CatalogIDs: []string{"CAP-INT-059"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m, Secret: `{"access_key":"x","secret_key":"x"}`})
	return err
}

// serverInfo is the part of /info that is read.
type serverInfo struct {
	Mode         string `json:"mode"`
	DeploymentID string `json:"deploymentID"`
	Buckets      struct {
		Count int64 `json:"count"`
	} `json:"buckets"`
	Objects struct {
		Count int64 `json:"count"`
	} `json:"objects"`
	Servers []struct {
		State    string `json:"state"`
		Endpoint string `json:"endpoint"`
		Version  string `json:"version"`
		Drives   []struct {
			State string `json:"state"`
		} `json:"drives"`
	} `json:"servers"`
}

func (c *client) info(ctx context.Context) (*serverInfo, error) {
	var si serverInfo
	ok, err := c.getJSON(ctx, "/info", nil, &si)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, provider.Permanent("the admin API answered 404 for /info: check admin_api_version (v3 for MinIO community releases)", nil)
	}
	return &si, nil
}

// Health reads the server information with the admin credentials.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	si, err := c.info(ctx)
	if err != nil {
		return err
	}
	if si.Mode != "" && si.Mode != "online" {
		return provider.WithCode(provider.Transient("MinIO reports mode "+si.Mode, nil), provider.CodeUnavailable)
	}
	return nil
}

type userInfo struct {
	PolicyName string   `json:"policyName,omitempty"`
	Status     string   `json:"status"`
	MemberOf   []string `json:"memberOf,omitempty"`
}

type groupDesc struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Members []string `json:"members"`
	Policy  string   `json:"policy"`
}

func (c *client) users(ctx context.Context) (map[string]userInfo, error) {
	code, b, err := c.call(ctx, "GET", "/list-users", nil, nil, "")
	if err != nil {
		return nil, err
	}
	out := map[string]userInfo{}
	if code == 404 {
		return out, nil
	}
	plain, err := decryptData(c.creds.SecretKey, b)
	if err != nil {
		return nil, provider.Transient("could not decrypt the user list", err)
	}
	return out, json.Unmarshal(plain, &out)
}

func (c *client) user(ctx context.Context, name string) (*userInfo, error) {
	var u userInfo
	ok, err := c.getJSON(ctx, "/user-info", url.Values{"accessKey": {name}}, &u)
	if err != nil || !ok {
		return nil, err
	}
	return &u, nil
}

func (c *client) groups(ctx context.Context) ([]groupDesc, error) {
	var names []string
	if _, err := c.getJSON(ctx, "/groups", nil, &names); err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]groupDesc, 0, len(names))
	for _, n := range names {
		g, err := c.group(ctx, n)
		if err != nil {
			return nil, err
		}
		if g != nil {
			out = append(out, *g)
		}
	}
	return out, nil
}

func (c *client) group(ctx context.Context, name string) (*groupDesc, error) {
	var g groupDesc
	ok, err := c.getJSON(ctx, "/group", url.Values{"group": {name}}, &g)
	if err != nil || !ok {
		return nil, err
	}
	return &g, nil
}

func (c *client) policies(ctx context.Context) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	_, err := c.getJSON(ctx, "/list-canned-policies", nil, &out)
	return out, err
}

// policy returns the policy document, or nil when it does not exist.
func (c *client) policy(ctx context.Context, name string) (json.RawMessage, error) {
	code, b, err := c.call(ctx, "GET", "/info-canned-policy", url.Values{"name": {name}}, nil, "")
	if err != nil || code == 404 {
		return nil, err
	}
	return json.RawMessage(b), nil
}

// splitPolicies reads MinIO's comma-separated policy list.
func splitPolicies(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Discover reads the server, users, groups and policies.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	si, err := c.info(ctx)
	if err != nil {
		return nil, err
	}
	root := "minio://" + c.base.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	attrs := map[string]any{"mode": si.Mode, "deployment_id": si.DeploymentID, "buckets": si.Buckets.Count, "objects": si.Objects.Count, "servers": len(si.Servers)}
	online, drives, ok := 0, 0, 0
	for _, s := range si.Servers {
		if s.State == "online" {
			online++
		}
		for _, d := range s.Drives {
			drives++
			if d.State == "ok" {
				ok++
			}
		}
		if s.Version != "" {
			attrs["version"] = s.Version
		}
	}
	attrs["servers_online"], attrs["drives"], attrs["drives_ok"] = online, drives, ok
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "minio.deployment", Name: c.base.Host, ProviderRef: root, Attrs: attrs})
	pols, err := c.policies(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(pols))
	for n := range pols {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "minio.policy", Name: n, ProviderRef: root + "/policy/" + n,
			Attrs: map[string]any{"builtin": builtinPolicies[n], "allows_admin": allowsAdmin(pols[n])}})
		rel(root, root+"/policy/"+n, "contains")
	}
	users, err := c.users(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(users))
	for k := range users {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		u := users[k]
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "minio.user", Name: k, ProviderRef: root + "/user/" + k,
			Attrs: map[string]any{"status": u.Status, "policies": splitPolicies(u.PolicyName), "groups": u.MemberOf}})
		rel(root, root+"/user/"+k, "contains")
		for _, pn := range splitPolicies(u.PolicyName) {
			rel(root+"/user/"+k, root+"/policy/"+pn, "depends_on")
		}
	}
	groups, err := c.groups(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "minio.group", Name: g.Name, ProviderRef: root + "/group/" + g.Name,
			Attrs: map[string]any{"status": g.Status, "members": len(g.Members), "policies": splitPolicies(g.Policy)}})
		rel(root, root+"/group/"+g.Name, "contains")
		for _, pn := range splitPolicies(g.Policy) {
			rel(root+"/group/"+g.Name, root+"/policy/"+pn, "depends_on")
		}
		for _, m := range g.Members {
			rel(root+"/user/"+m, root+"/group/"+g.Name, "depends_on")
		}
	}
	o.Coverage = map[string]any{"policies": len(pols), "users": len(users), "groups": len(groups), "buckets": "use the s3 provider"}
	return o, nil
}

// allowsAdmin reports whether a policy document allows any admin:* action.
func allowsAdmin(doc json.RawMessage) bool {
	var d struct {
		Statement []struct {
			Effect string `json:"Effect"`
			Action any    `json:"Action"`
		} `json:"Statement"`
	}
	if json.Unmarshal(doc, &d) != nil {
		return false
	}
	for _, s := range d.Statement {
		if s.Effect != "Allow" {
			continue
		}
		var acts []string
		switch a := s.Action.(type) {
		case string:
			acts = []string{a}
		case []any:
			for _, x := range a {
				acts = append(acts, fmt.Sprint(x))
			}
		}
		for _, a := range acts {
			if a == "*" || strings.HasPrefix(a, "admin:") {
				return true
			}
		}
	}
	return false
}
