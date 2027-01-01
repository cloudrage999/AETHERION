// Package gcp is the first-party provider for Google Cloud projects (CAP-INF-004): a service
// account key exchanged for an OAuth 2.0 access token (RFC 7523 JWT bearer grant, RS256) and the
// Compute Engine API for discovery of instances, persistent disks, networks and firewall rules
// open to the internet, instance start/stop and persistent-disk snapshots. Zone operations are
// followed until DONE.
package gcp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "gcp"

// Provider implements provider.Provider for Google Cloud.
type Provider struct {
	// Poll is the operation polling interval (tests shorten it).
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

var (
	projectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	nameRe    = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
	zoneRe    = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]-[a-z]$`)
)

const scope = "https://www.googleapis.com/auth/compute"

type key struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	TokenURI     string `json:"token_uri"`
}

type client struct {
	api     *restclient.Client
	project string
}

func cfg(m map[string]any) (project string, zones []string, err error) {
	project = provider.StringParam(m, "project_id")
	if !projectRe.MatchString(project) {
		return "", nil, provider.Permanent("project_id must be a Google Cloud project id", nil)
	}
	zones = provider.StringListParam(m, "zones")
	for _, z := range zones {
		if !zoneRe.MatchString(z) {
			return "", nil, provider.Permanent("zone "+z+" is not a Compute Engine zone", nil)
		}
	}
	return
}

// assertion builds the signed RS256 JWT of the service account (RFC 7523).
func assertion(k key, aud string, now time.Time) (string, error) {
	blk, _ := pem.Decode([]byte(k.PrivateKey))
	if blk == nil {
		return "", provider.WithCode(provider.Permanent("the service account key has no PEM private key", nil), provider.CodeAuth)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return "", provider.WithCode(provider.Permanent("the service account private key is not PKCS#8", nil), provider.CodeAuth)
	}
	rk, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", provider.WithCode(provider.Permanent("the service account key is not RSA", nil), provider.CodeAuth)
	}
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.PrivateKeyID})
	c, _ := json.Marshal(map[string]any{"iss": k.ClientEmail, "scope": scope, "aud": aud, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	in := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return in + "." + enc.EncodeToString(sig), nil
}

func newClient(ctx context.Context, cn provider.Connection) (*client, error) {
	project, _, err := cfg(cn.Config)
	if err != nil {
		return nil, err
	}
	var k key
	if json.Unmarshal([]byte(cn.Secret), &k) != nil || k.Type != "service_account" || k.ClientEmail == "" {
		return nil, provider.WithCode(provider.Permanent("the secret must be a service account JSON key", nil), provider.CodeAuth)
	}
	allow := provider.BoolParam(cn.Config, "allow_http", false)
	tokenURI := k.TokenURI
	if o := provider.StringParam(cn.Config, "token_uri"); o != "" {
		tokenURI = o
	}
	if tokenURI == "" {
		tokenURI = "https://oauth2.googleapis.com/token"
	}
	tu, err := url.Parse(tokenURI)
	if err != nil || tu.Host == "" {
		return nil, provider.Permanent("token_uri is not a URL", nil)
	}
	tc, err := restclient.New(tu.Scheme+"://"+tu.Host, allow)
	if err != nil {
		return nil, err
	}
	jwt, err := assertion(k, tokenURI, time.Now())
	if err != nil {
		return nil, err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	code, b, err := tc.Raw(ctx, "POST", tu.RequestURI(), []byte(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil && code != 400 && code != 401 {
		return nil, err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(b, &tok)
	if tok.AccessToken == "" {
		return nil, provider.WithCode(provider.Permanent("Google refused the service account: "+tok.Error, nil), provider.CodeAuth)
	}
	base := strings.TrimRight(provider.StringParam(cn.Config, "compute_endpoint"), "/")
	if base == "" {
		base = "https://compute.googleapis.com"
	}
	ac, err := restclient.New(base, allow)
	if err != nil {
		return nil, err
	}
	ac.Bearer = tok.AccessToken
	return &client{api: ac, project: project}, nil
}

func (c *client) p(s string) string { return "/compute/v1/projects/" + c.project + s }

type gerr struct {
	Error struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *client) get(ctx context.Context, path string, out any) (int, error) {
	code, err := c.api.Do(ctx, "GET", path, nil, out)
	if err != nil {
		return code, err
	}
	switch code {
	case 200, 404:
		return code, nil
	case 401, 403:
		return code, provider.WithCode(provider.Permanent(fmt.Sprintf("Compute Engine refused %s (%d)", path, code), nil), provider.CodeAuth)
	}
	return code, provider.Business("Compute Engine answered %d for %s", code, path)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	zone := provider.ParamSpec{Name: "zone", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "Google Cloud", Category: "cloud", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"SIMULATED Google OAuth 2.0 token endpoint and Compute Engine v1 API only; never run against a real project"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "project_id", Type: "string", Required: true},
			{Name: "zones", Type: "string_list", Description: "Limit changes to these zones"},
			{Name: "compute_endpoint", Type: "string", Description: "Private Service Connect or emulator endpoint"},
			{Name: "token_uri", Type: "string"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "A service account JSON key (roles/compute.viewer, plus roles/compute.instanceAdmin.v1 and roles/compute.storageAdmin for the operations), stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "gcp.set_instance_state", Title: "Start or stop an instance", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "running starts a TERMINATED instance; terminated stops a RUNNING one (an ephemeral external IP is released).",
				Rollback:    "gcp.set_instance_state with the previous state",
				Undo:        []provider.Undo{{Operation: "gcp.set_instance_state", Params: map[string]any{"zone": "$param:zone", "instance": "$param:instance", "state": "$fact:previous_state"}, Values: map[string]map[string]any{"state": {"RUNNING": "running", "TERMINATED": "terminated"}}}},
				Params:      []provider.ParamSpec{zone, {Name: "instance", Type: "string", Required: true}, {Name: "state", Type: "string", Required: true, Enum: []string{"running", "terminated"}}}},
			{Name: "gcp.create_snapshot", Title: "Snapshot a persistent disk", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a snapshot of a zonal persistent disk. An existing snapshot from the same disk is a no-op.",
				Rollback:    "delete the snapshot in Google Cloud",
				Params:      []provider.ParamSpec{zone, {Name: "disk", Type: "string", Required: true}, {Name: "name", Type: "string", Required: true}}},
		},
		Limitations: []string{"Built against the documented Compute Engine v1 and Google OAuth 2.0 APIs and tested only against a SIMULATED service: no real project has been used.",
			"Discovery covers instances, disks, networks and firewall rules; GKE, Cloud SQL, Cloud Storage and billing are not read.",
			"Only service account JSON keys; workload identity federation is not supported yet. Nothing is deleted."},
		CatalogIDs: []string{"CAP-INF-004"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error { _, _, err := cfg(m); return err }

// Health signs in and reads the project.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(ctx, cn)
	if err != nil {
		return err
	}
	code, err := c.get(ctx, c.p(""), &struct{}{})
	if err == nil && code == 404 {
		return provider.WithCode(provider.Permanent("project "+c.project+" not found", nil), provider.CodeNotFound)
	}
	return err
}

type instance struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Zone              string `json:"zone"`
	Status            string `json:"status"`
	MachineType       string `json:"machineType"`
	NetworkInterfaces []struct {
		Network       string `json:"network"`
		NetworkIP     string `json:"networkIP"`
		AccessConfigs []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
	Disks []struct {
		Source string `json:"source"`
	} `json:"disks"`
}

func last(u string) string { return u[strings.LastIndex(u, "/")+1:] }

// maxPages bounds one list at 500 items a page.
const maxPages = 200

// pages follows nextPageToken. It fails rather than return part of a list, because what is
// missing from a list reads as deleted.
func (c *client) pages(path string, get func(path string) (next string, err error)) error {
	tok := ""
	for i := 0; i < maxPages; i++ {
		p := c.p(path + "?maxResults=500")
		if tok != "" {
			p += "&pageToken=" + url.QueryEscape(tok)
		}
		next, err := get(p)
		if err != nil || next == "" {
			return err
		}
		tok = next
	}
	return provider.Business("more than %d items under %s; split the connection by project", maxPages*500, path)
}

// aggregated pages an aggregatedList endpoint and decodes each scoped item list.
func (c *client) aggregated(ctx context.Context, kind, field string, each func(json.RawMessage)) error {
	return c.pages("/aggregated/"+kind, func(path string) (string, error) {
		var page struct {
			Items         map[string]map[string]json.RawMessage `json:"items"`
			NextPageToken string                                `json:"nextPageToken"`
		}
		if _, err := c.get(ctx, path, &page); err != nil {
			return "", err
		}
		keys := make([]string, 0, len(page.Items))
		for k := range page.Items {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			var items []json.RawMessage
			_ = json.Unmarshal(page.Items[k][field], &items)
			for _, it := range items {
				each(it)
			}
		}
		return page.NextPageToken, nil
	})
}

// Discover reads instances, disks, networks and firewall rules.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	root := "gcp://" + c.project
	ref := func(kind, zone, name string) string {
		if zone != "" {
			return root + "/zones/" + zone + "/" + kind + "/" + name
		}
		return root + "/global/" + kind + "/" + name
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "gcp.project", Name: c.project, ProviderRef: root})
	cov := map[string]any{}
	n := 0
	err = c.aggregated(ctx, "instances", "instances", func(r json.RawMessage) {
		var in instance
		_ = json.Unmarshal(r, &in)
		z := last(in.Zone)
		self := ref("instances", z, in.Name)
		attrs := map[string]any{"zone": z, "machine_type": last(in.MachineType)}
		for _, ni := range in.NetworkInterfaces {
			attrs["private_ip"] = ni.NetworkIP
			for _, ac := range ni.AccessConfigs {
				if ac.NatIP != "" {
					attrs["public_ip"] = ac.NatIP
				}
			}
			rel(self, ref("networks", "", last(ni.Network)), "connected_to")
		}
		for _, d := range in.Disks {
			rel(self, ref("disks", z, last(d.Source)), "depends_on")
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "gcp.instance", Name: in.Name, ProviderRef: self, Attrs: attrs, ObservedState: map[string]any{"status": in.Status}})
		rel(root, self, "contains")
		n++
	})
	if err != nil {
		return nil, err
	}
	cov["instances"], n = n, 0
	err = c.aggregated(ctx, "disks", "disks", func(r json.RawMessage) {
		var d struct {
			Name, Zone, Status string
			SizeGb             string `json:"sizeGb"`
		}
		_ = json.Unmarshal(r, &d)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "gcp.disk", Name: d.Name, ProviderRef: ref("disks", last(d.Zone), d.Name), Attrs: map[string]any{"size_gb": d.SizeGb}, ObservedState: map[string]any{"status": d.Status}})
		n++
	})
	if err != nil {
		return nil, err
	}
	cov["disks"] = n
	type netsItem struct {
		Name                  string `json:"name"`
		AutoCreateSubnetworks bool   `json:"autoCreateSubnetworks"`
	}
	var nets struct{ Items []netsItem }
	if err := c.pages("/global/networks", func(path string) (string, error) {
		var page struct {
			Items         []netsItem `json:"items"`
			NextPageToken string     `json:"nextPageToken"`
		}
		_, err := c.get(ctx, path, &page)
		nets.Items = append(nets.Items, page.Items...)
		return page.NextPageToken, err
	}); err != nil {
		return nil, err
	}
	for _, nw := range nets.Items {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "gcp.network", Name: nw.Name, ProviderRef: ref("networks", "", nw.Name), Attrs: map[string]any{"auto_subnets": nw.AutoCreateSubnetworks}})
	}
	cov["networks"] = len(nets.Items)
	type fwsItem struct {
		Name         string   `json:"name"`
		Network      string   `json:"network"`
		Direction    string   `json:"direction"`
		Disabled     bool     `json:"disabled"`
		SourceRanges []string `json:"sourceRanges"`
		Allowed      []struct {
			Protocol string   `json:"IPProtocol"`
			Ports    []string `json:"ports"`
		} `json:"allowed"`
	}
	var fws struct{ Items []fwsItem }
	if err := c.pages("/global/firewalls", func(path string) (string, error) {
		var page struct {
			Items         []fwsItem `json:"items"`
			NextPageToken string    `json:"nextPageToken"`
		}
		_, err := c.get(ctx, path, &page)
		fws.Items = append(fws.Items, page.Items...)
		return page.NextPageToken, err
	}); err != nil {
		return nil, err
	}
	for _, f := range fws.Items {
		open := !f.Disabled && f.Direction != "EGRESS" && len(f.Allowed) > 0 && slices.Contains(f.SourceRanges, "0.0.0.0/0")
		var allowed []string
		for _, a := range f.Allowed {
			allowed = append(allowed, a.Protocol+":"+strings.Join(a.Ports, ","))
		}
		self := ref("firewalls", "", f.Name)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "gcp.firewall", Name: f.Name, ProviderRef: self,
			Attrs: map[string]any{"direction": f.Direction, "allowed": allowed, "open_to_internet": open}, ObservedState: map[string]any{"disabled": f.Disabled}})
		rel(self, ref("networks", "", last(f.Network)), "applies_to")
	}
	cov["firewalls"] = len(fws.Items)
	o.Coverage = cov
	return o, nil
}

// wait follows a zone operation until DONE.
func (p *Provider) wait(ctx context.Context, c *client, zone, op string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		var st struct {
			Status string `json:"status"`
			Error  *struct {
				Errors []struct{ Code, Message string } `json:"errors"`
			} `json:"error"`
		}
		if _, err := c.get(ctx, c.p("/zones/"+zone+"/operations/"+url.PathEscape(op)), &st); err != nil {
			return err
		}
		if st.Status == "DONE" {
			if st.Error != nil && len(st.Error.Errors) > 0 {
				return provider.Business("Compute Engine operation failed: %s %s", st.Error.Errors[0].Code, st.Error.Errors[0].Message)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient("Compute Engine operation still running", nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum)
}
