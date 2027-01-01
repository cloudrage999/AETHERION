// Package ociregistry is the first-party provider for OCI distribution registries (Docker
// Registry, Harbor, GitLab, GHCR and others that implement the OCI Distribution API). It
// discovers repositories, tags and digests, and promotes an image by digest to a tag (for
// example "prod"), verified by resolving the tag again.
package ociregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "oci_registry"

// Provider implements provider.Provider for OCI registries.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	repoRe   = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*){0,6}$`)
	tagRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	digestRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// manifestTypes are accepted when reading manifests.
var manifestTypes = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

type client struct {
	base       *url.URL
	user, pass string
	http       *http.Client
	mu         sync.Mutex
	tokens     map[string]string // scope -> bearer token
}

func newClient(cn provider.Connection) (*client, error) {
	u, err := url.Parse(strings.TrimRight(provider.StringParam(cn.Config, "url"), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, provider.Permanent("url must be the registry base URL, https://registry.example", err)
	}
	if u.Scheme == "http" && !provider.BoolParam(cn.Config, "allow_http", false) {
		return nil, provider.Permanent("plain http registries need allow_http (credentials and manifests would travel unencrypted)", nil)
	}
	return &client{base: u, user: provider.StringParam(cn.Config, "user"), pass: cn.Secret, tokens: map[string]string{},
		http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}}}, nil
}

// do sends a request, following the Bearer token challenge when the registry asks for one.
func (c *client) do(ctx context.Context, method, path, scope, accept string, body []byte, ctype string) (*http.Response, []byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		c.mu.Lock()
		tok := c.tokens[scope]
		c.mu.Unlock()
		switch {
		case tok != "":
			req.Header.Set("Authorization", "Bearer "+tok)
		case c.user != "":
			req.SetBasicAuth(c.user, c.pass)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, nil, provider.WithCode(provider.Transient("registry unreachable", err), provider.CodeUnavailable)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode == 401 && attempt == 0 {
			if ch := resp.Header.Get("WWW-Authenticate"); strings.HasPrefix(strings.ToLower(ch), "bearer ") {
				if err := c.token(ctx, ch, scope); err != nil {
					return nil, nil, err
				}
				continue
			}
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return resp, b, provider.WithCode(provider.Permanent("registry refused the credentials", nil), provider.CodeAuth)
		}
		if resp.StatusCode == 429 {
			return resp, b, provider.RateLimited("registry rate limited", 10*time.Second, nil)
		}
		if resp.StatusCode >= 500 {
			return resp, b, provider.Transient(fmt.Sprintf("registry error %d", resp.StatusCode), nil)
		}
		return resp, b, nil
	}
	return nil, nil, provider.WithCode(provider.Permanent("registry authentication failed", nil), provider.CodeAuth)
}

func (c *client) token(ctx context.Context, challenge, scope string) error {
	params := map[string]string{}
	for _, part := range strings.Split(challenge[len("bearer "):], ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		params[strings.ToLower(k)] = strings.Trim(v, `"`)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" && !(realm.Scheme == "http" && c.base.Scheme == "http") {
		return provider.Permanent("registry token realm is not usable", err)
	}
	q := realm.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if scope != "" {
		q.Set("scope", scope)
	} else if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	realm.RawQuery = q.Encode()
	req, _ := http.NewRequestWithContext(ctx, "GET", realm.String(), nil)
	if c.user != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return provider.Transient("token service unreachable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return provider.WithCode(provider.Permanent("token service refused the credentials", nil), provider.CodeAuth)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return provider.Transient("unreadable token response", err)
	}
	if t.Token == "" {
		t.Token = t.AccessToken
	}
	c.mu.Lock()
	c.tokens[scope] = t.Token
	c.mu.Unlock()
	return nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "OCI registry", Category: "registry", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"CNCF Distribution (registry:2)"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string"},
			{Name: "repositories", Type: "string_list", Description: "Repositories to discover when the registry does not allow listing (_catalog)"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Password or access token for the user, stored as a secret reference.",
		Operations: []provider.OperationSpec{{Name: "oci_registry.promote", Title: "Promote image by digest", Support: provider.Supported, BaseRisk: "medium",
			Description: "Points a tag at an existing manifest digest (the manifest bytes are copied unchanged, so the digest is identical). Verification resolves the tag and compares digests.",
			Idempotent:  true, PlanExact: true, Rollback: "promote the previous digest recorded in the plan",
			Undo: provider.UndoBy("oci_registry.promote", "repository", "tag", "digest=$fact:previous_digest"),
			Params: []provider.ParamSpec{{Name: "repository", Type: "string", Required: true}, {Name: "digest", Type: "string", Required: true, Description: "sha256:..."},
				{Name: "tag", Type: "string", Required: true}}},
			{Name: opDelete, Title: "Delete image manifest", Support: provider.Supported, BaseRisk: "high", Destructive: true,
				Description: "Deletes a manifest by digest, which removes every tag pointing to it (the plan lists them). Used by artifact repository retention.",
				Idempotent:  true, PlanExact: true, Rollback: "none: push the image again from its source",
				Params:      []provider.ParamSpec{{Name: "repository", Type: "string", Required: true}, {Name: "digest", Type: "string", Required: true, Description: "sha256:..."}},
				Limitations: []string{"the registry must allow deletes", "blobs are reclaimed only by the registry's garbage collection"}}},
		Limitations: []string{"Discovery is bounded to 200 repositories and 100 tags each.", "Images are never pulled; layers are not inspected.",
			"Harbor projects, robot accounts and replication are not managed; Harbor is expected to work through the OCI API but is untested."},
		CatalogIDs: []string{"CAP-INT-031", "CAP-DEL-005"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m})
	return err
}

// Health calls /v2/.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	resp, _, err := c.do(ctx, "GET", "/v2/", "", "", nil, "")
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return provider.Permanent(fmt.Sprintf("not an OCI registry (/v2/ answered %d)", resp.StatusCode), nil)
	}
	return nil
}

func pull(repo string) string { return "repository:" + repo + ":pull" }

// resolve returns the digest a tag points at ("" when absent).
func (c *client) resolve(ctx context.Context, repo, ref string) (string, error) {
	resp, _, err := c.do(ctx, "HEAD", "/v2/"+repo+"/manifests/"+ref, pull(repo), manifestTypes, nil, "")
	if err != nil {
		return "", err
	}
	if resp.StatusCode == 404 {
		return "", nil
	}
	if resp.StatusCode != 200 {
		return "", provider.Business("manifest %s:%s answered %d", repo, ref, resp.StatusCode)
	}
	return resp.Header.Get("Docker-Content-Digest"), nil
}

// Discover lists repositories, tags and digests.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	root := "oci://" + c.base.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"layers", "image configs"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "oci.registry", Name: c.base.Host, ProviderRef: root})
	repos := provider.StringListParam(cn.Config, "repositories")
	if len(repos) == 0 {
		resp, b, err := c.do(ctx, "GET", "/v2/_catalog?n=200", "registry:catalog:*", "", nil, "")
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			o.NotRead("the registry does not allow listing repositories; set repositories in the connection", provider.Scope{Type: "oci.repository"})
		} else {
			var cat struct {
				Repositories []string `json:"repositories"`
			}
			_ = json.Unmarshal(b, &cat)
			repos = cat.Repositories
			if len(repos) >= 200 {
				o.NotRead("repositories discovered for the first 200 only", provider.Scope{Type: "oci.repository"})
			}
		}
	}
	for _, repo := range repos {
		if !repoRe.MatchString(repo) {
			continue
		}
		rref := root + "/" + repo
		resp, b, err := c.do(ctx, "GET", "/v2/"+repo+"/tags/list?n=100", pull(repo), "", nil, "")
		if err != nil || resp.StatusCode != 200 {
			o.NotRead("tags of "+repo+" not readable", provider.Scope{Type: "oci.repository", Under: rref})
			continue
		}
		var tl struct {
			Tags []string `json:"tags"`
		}
		_ = json.Unmarshal(b, &tl)
		tags := map[string]any{}
		for i, t := range tl.Tags {
			if i >= 100 {
				break
			}
			d, err := c.resolve(ctx, repo, t)
			if err == nil {
				tags[t] = d
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "oci.repository", Name: repo, ProviderRef: rref,
			Attrs: map[string]any{"tags": tags}, ObservedState: map[string]any{"tag_count": len(tl.Tags)}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: rref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

func parse(r provider.ChangeRequest) (repo, digest, tag string, err error) {
	repo, digest, tag = provider.StringParam(r.Params, "repository"), provider.StringParam(r.Params, "digest"), provider.StringParam(r.Params, "tag")
	if r.Operation != "oci_registry.promote" {
		return "", "", "", provider.Business("unknown operation %q", r.Operation)
	}
	if !repoRe.MatchString(repo) || !digestRe.MatchString(digest) || !tagRe.MatchString(tag) {
		return "", "", "", provider.Business("repository, digest (sha256:...) and tag must be valid")
	}
	return repo, digest, tag, nil
}

// Plan resolves the tag and checks the digest exists.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation == opDelete {
		return p.planDelete(ctx, cn, r)
	}
	repo, digest, tag, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	if d, err := c.resolve(ctx, repo, digest); err != nil {
		return nil, err
	} else if d == "" {
		return nil, provider.WithCode(provider.Business("%s@%s does not exist in the registry", repo, digest), provider.CodeNotFound)
	}
	cur, err := c.resolve(ctx, repo, tag)
	if err != nil {
		return nil, err
	}
	ref := "oci://" + c.base.Host + "/" + repo + ":" + tag
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"previous_digest": cur, "digest": digest}}
	if cur == digest {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "oci.tag", ProviderRef: ref}}
		return pl, nil
	}
	act, detail := "create", "-> "+digest
	if cur != "" {
		act, detail = "update", cur+" -> "+digest
	}
	pl.Statements = []string{fmt.Sprintf("PUT /v2/%s/manifests/%s (manifest %s, bytes unchanged)", repo, tag, digest)}
	pl.Changes = []provider.PlannedChange{{Action: act, Type: "oci.tag", ProviderRef: ref, Detail: detail}}
	return pl, nil
}

// Apply copies the manifest bytes to the tag.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if r.Operation == opDelete {
		return p.applyDelete(ctx, cn, r)
	}
	repo, digest, tag, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	resp, body, err := c.do(ctx, "GET", "/v2/"+repo+"/manifests/"+digest, pull(repo), manifestTypes, nil, "")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, provider.Business("manifest %s answered %d", digest, resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	resp, b, err := c.do(ctx, "PUT", "/v2/"+repo+"/manifests/"+tag, "repository:"+repo+":pull,push", "", body, ct)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 201 {
		return nil, provider.Business("registry refused the tag (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if got := resp.Header.Get("Docker-Content-Digest"); got != "" && got != digest {
		return nil, provider.Business("registry stored digest %s, expected %s", got, digest)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{repo + ":" + tag + " -> " + digest}}, nil
}

// Verify resolves the tag again.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	if r.Operation == opDelete {
		return p.verifyDelete(ctx, cn, r)
	}
	repo, digest, tag, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	got, err := c.resolve(ctx, repo, tag)
	if err != nil {
		return nil, err
	}
	ok := got == digest
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: "tag resolves to the digest", Passed: ok, Detail: fmt.Sprintf("%s:%s -> %s", repo, tag, got)}}}, nil
}
