// Package vaultpki is the first-party certificate lifecycle provider for the HashiCorp Vault
// PKI secrets engine (CAP-INF-013). It discovers issuers, roles and issued certificates with
// their expiry and revocation state, issues or rotates a certificate into a KV v2 path that
// the consuming service reads (the private key goes from Vault to Vault and is never
// returned, logged or kept by AETHERION), optionally revokes the certificate it replaces, and
// revokes certificates by serial. Every change is verified by reading Vault back.
package vaultpki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "vaultpki"

// MaxCertificates bounds discovery.
const MaxCertificates = 500

// Provider implements provider.Provider for Vault PKI.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	mountRe  = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
	roleRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	pathRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	serialRe = regexp.MustCompile(`^[0-9a-f]{2}([:-][0-9a-f]{2}){0,63}$`)
	ttlRe    = regexp.MustCompile(`^[0-9]{1,6}[smhd]$`)
	hostRe   = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$`)
)

type conf struct {
	c        *restclient.Client
	mount    string
	kv       string
	endpoint string
}

func client(cn provider.Connection) (*conf, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	c.Header = map[string]string{"X-Vault-Token": cn.Secret}
	if ns := provider.StringParam(cn.Config, "namespace"); ns != "" {
		c.Header["X-Vault-Namespace"] = ns
	}
	mount := strings.Trim(provider.StringParam(cn.Config, "mount"), "/")
	if mount == "" {
		mount = "pki"
	}
	kv := strings.Trim(provider.StringParam(cn.Config, "kv_mount"), "/")
	if kv == "" {
		kv = "secret"
	}
	if !mountRe.MatchString(mount) || !mountRe.MatchString(kv) {
		return nil, provider.Permanent("mount and kv_mount must be Vault mount paths", nil)
	}
	u, _ := url.Parse(c.Base)
	return &conf{c: c, mount: mount, kv: kv, endpoint: u.Host}, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	store := provider.ParamSpec{Name: "store_path", Type: "string", Required: true, Description: "KV v2 path (under kv_mount) where the consuming service reads certificate, private_key and ca_chain"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Vault PKI certificates", Category: "security", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"HashiCorp Vault 1.18 (PKI and KV v2 engines)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "mount", Type: "string", Default: "pki"},
			{Name: "kv_mount", Type: "string", Default: "secret", Description: "KV v2 mount that issued certificates are written to"},
			{Name: "namespace", Type: "string", Description: "Vault Enterprise namespace"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "A Vault token whose policy allows the PKI mount (read, list, issue/<role>, revoke) and the KV paths certificates are stored in, as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "vaultpki.issue_certificate", Title: "Issue or rotate certificate", Support: provider.Supported, BaseRisk: "medium", PlanExact: true,
				Description: "Issues a certificate from a PKI role and writes certificate, private key and CA chain to a KV v2 path in the same Vault. If the path already holds a certificate, this is a rotation; revoke_previous then revokes the one it replaces. The private key is never returned to AETHERION.",
				Rollback:    "KV v2 keeps the previous version of the stored certificate; restore it with kv rollback (a revoked previous certificate cannot be un-revoked)",
				Params: []provider.ParamSpec{{Name: "role", Type: "string", Required: true}, {Name: "common_name", Type: "string", Required: true},
					{Name: "alt_names", Type: "string", Description: "Comma-separated DNS names"}, {Name: "ttl", Type: "string", Description: "For example 720h; capped by the role"},
					store, {Name: "revoke_previous", Type: "bool", Default: false}}},
			{Name: "vaultpki.revoke_certificate", Title: "Revoke certificate", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Revokes a certificate by serial; it is published in the CRL.", Rollback: "none: revocation is permanent; issue a new certificate",
				Params: []provider.ParamSpec{{Name: "serial", Type: "string", Required: true}}},
		},
		Limitations: []string{"Discovery lists at most 500 certificates per mount.", "Issuers, roles and CRL settings are observed, not managed.",
			"ACME and cert-manager are not driven; consumers read the KV path (for example through Vault Agent or the External Secrets Operator)."},
		CatalogIDs: []string{"CAP-INF-013"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health checks that Vault is unsealed and the token can read the mount.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	var h struct {
		Sealed bool `json:"sealed"`
	}
	if _, err := c.c.Do(ctx, "GET", "/v1/sys/health?standbyok=true", nil, &h); err != nil {
		return err
	}
	if h.Sealed {
		return provider.Transient("vault is sealed", nil)
	}
	code, err := c.c.Do(ctx, "GET", "/v1/"+c.mount+"/roles?list=true", nil, nil)
	if err == nil && code == 404 {
		var mounts map[string]any
		if _, err := c.c.Do(ctx, "GET", "/v1/sys/mounts/"+c.mount, nil, &mounts); err != nil {
			return err
		}
	}
	return err
}

type certInfo struct {
	Serial      string
	Cert        *x509.Certificate
	RevokedAt   int64
	Certificate string
}

func parseCert(s string) (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, provider.Transient("vault returned no PEM certificate", nil)
	}
	return x509.ParseCertificate(b.Bytes)
}

func (c *conf) cert(ctx context.Context, serial string) (*certInfo, error) {
	var out struct {
		Data struct {
			Certificate    string `json:"certificate"`
			RevocationTime int64  `json:"revocation_time"`
		} `json:"data"`
	}
	code, err := c.c.Do(ctx, "GET", "/v1/"+c.mount+"/cert/"+serial, nil, &out)
	if err != nil {
		return nil, err
	}
	if code == 404 || out.Data.Certificate == "" {
		return nil, nil
	}
	x, err := parseCert(out.Data.Certificate)
	if err != nil {
		return nil, err
	}
	return &certInfo{Serial: serial, Cert: x, RevokedAt: out.Data.RevocationTime}, nil
}

func (c *conf) list(ctx context.Context, path string) ([]string, error) {
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	code, err := c.c.Do(ctx, "GET", "/v1/"+path+"?list=true", nil, &out)
	if err != nil || code == 404 {
		return nil, err
	}
	return out.Data.Keys, nil
}

func certAttrs(ci *certInfo, now time.Time) map[string]any {
	x := ci.Cert
	return map[string]any{"serial": ci.Serial, "common_name": x.Subject.CommonName, "dns_names": x.DNSNames, "issuer": x.Issuer.CommonName,
		"not_before": x.NotBefore.UTC().Format(time.RFC3339), "not_after": x.NotAfter.UTC().Format(time.RFC3339),
		"days_left": int(x.NotAfter.Sub(now).Hours() / 24), "revoked": ci.RevokedAt > 0, "is_ca": x.IsCA}
}

// Discover lists issuers, roles and issued certificates.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	root := "vaultpki://" + c.endpoint + "/" + c.mount
	o := &provider.Observation{ObservedAt: now}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "vaultpki.mount", Name: c.mount, ProviderRef: root, Attrs: map[string]any{"endpoint": c.endpoint}})
	contains := func(dst string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: dst, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	issuers, err := c.list(ctx, c.mount+"/issuers")
	if err != nil {
		return nil, err
	}
	for _, id := range issuers {
		var is struct {
			Data struct {
				IssuerName  string `json:"issuer_name"`
				Certificate string `json:"certificate"`
			} `json:"data"`
		}
		if _, err := c.c.Do(ctx, "GET", "/v1/"+c.mount+"/issuer/"+url.PathEscape(id), nil, &is); err != nil {
			return nil, err
		}
		attrs := map[string]any{"issuer_id": id, "issuer_name": is.Data.IssuerName}
		if x, err := parseCert(is.Data.Certificate); err == nil {
			attrs["common_name"], attrs["not_after"] = x.Subject.CommonName, x.NotAfter.UTC().Format(time.RFC3339)
			attrs["days_left"] = int(x.NotAfter.Sub(now).Hours() / 24)
		}
		ref := root + "/issuer/" + id
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "vaultpki.issuer", Name: firstNonEmpty(is.Data.IssuerName, id), ProviderRef: ref, Attrs: attrs})
		contains(ref)
	}
	roles, err := c.list(ctx, c.mount+"/roles")
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		var rd struct {
			Data struct {
				AllowedDomains []string `json:"allowed_domains"`
				MaxTTL         int64    `json:"max_ttl"`
				AllowAny       bool     `json:"allow_any_name"`
			} `json:"data"`
		}
		if _, err := c.c.Do(ctx, "GET", "/v1/"+c.mount+"/roles/"+url.PathEscape(r), nil, &rd); err != nil {
			return nil, err
		}
		ref := root + "/role/" + r
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "vaultpki.role", Name: r, ProviderRef: ref,
			Attrs: map[string]any{"allowed_domains": rd.Data.AllowedDomains, "max_ttl_s": rd.Data.MaxTTL, "allow_any_name": rd.Data.AllowAny}})
		contains(ref)
	}
	serials, err := c.list(ctx, c.mount+"/certs")
	if err != nil {
		return nil, err
	}
	if len(serials) > MaxCertificates {
		o.NotRead(fmt.Sprintf("%d certificates; only the first %d are listed", len(serials), MaxCertificates), provider.Scope{Type: "tls.certificate"})
		serials = serials[:MaxCertificates]
	}
	for _, s := range serials {
		ci, err := c.cert(ctx, s)
		if err != nil {
			return nil, err
		}
		if ci == nil || ci.Cert.IsCA {
			continue
		}
		ref := root + "/cert/" + s
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "tls.certificate", Name: ci.Cert.Subject.CommonName, ProviderRef: ref, Attrs: certAttrs(ci, now)})
		contains(ref)
	}
	return o, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

type issueReq struct {
	role, cn, alt, ttl, path string
	revokePrev               bool
}

func issueParams(r provider.ChangeRequest) (*issueReq, error) {
	q := &issueReq{role: provider.StringParam(r.Params, "role"), cn: strings.ToLower(provider.StringParam(r.Params, "common_name")),
		alt: provider.StringParam(r.Params, "alt_names"), ttl: provider.StringParam(r.Params, "ttl"),
		path: strings.Trim(provider.StringParam(r.Params, "store_path"), "/"), revokePrev: provider.BoolParam(r.Params, "revoke_previous", false)}
	if !roleRe.MatchString(q.role) {
		return nil, provider.Business("role is required (letters, digits, _ . -)")
	}
	if !hostRe.MatchString(q.cn) || len(q.cn) > 253 {
		return nil, provider.Business("common_name must be a DNS name")
	}
	for _, a := range strings.Split(q.alt, ",") {
		if a = strings.TrimSpace(a); a != "" && !hostRe.MatchString(a) {
			return nil, provider.Business("alt_names must be comma-separated DNS names")
		}
	}
	if q.ttl != "" && !ttlRe.MatchString(q.ttl) {
		return nil, provider.Business("ttl must look like 720h, 30d or 3600s")
	}
	if !pathRe.MatchString(q.path) || len(q.path) > 256 || strings.Contains("/"+q.path+"/", "/../") || strings.Contains("/"+q.path+"/", "/./") {
		return nil, provider.Business("store_path must be a KV path such as services/checkout/tls")
	}
	return q, nil
}

// stored reads only the public part of what the KV path holds; the private key in the same
// secret is never decoded into anything AETHERION keeps.
func (c *conf) stored(ctx context.Context, path string) (serial, previous string, err error) {
	var out struct {
		Data struct {
			Data struct {
				Serial         string `json:"serial"`
				PreviousSerial string `json:"previous_serial"`
			} `json:"data"`
		} `json:"data"`
	}
	code, err := c.c.Do(ctx, "GET", "/v1/"+c.kv+"/data/"+path, nil, &out)
	if err != nil || code == 404 {
		return "", "", err
	}
	return out.Data.Data.Serial, out.Data.Data.PreviousSerial, nil
}

// Plan checks the role and the current contents of the store path, or the certificate to revoke.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	root := "vaultpki://" + c.endpoint + "/" + c.mount
	switch r.Operation {
	case "vaultpki.issue_certificate":
		q, err := issueParams(r)
		if err != nil {
			return nil, err
		}
		var role struct {
			Data struct {
				MaxTTL int64 `json:"max_ttl"`
			} `json:"data"`
		}
		code, err := c.c.Do(ctx, "GET", "/v1/"+c.mount+"/roles/"+q.role, nil, &role)
		if err != nil {
			return nil, err
		}
		if code == 404 {
			return nil, provider.Business("role %s does not exist on mount %s", q.role, c.mount)
		}
		prev, _, err := c.stored(ctx, q.path)
		if err != nil {
			return nil, err
		}
		target := "kv://" + c.endpoint + "/" + c.kv + "/" + q.path
		pl := &provider.Plan{Exact: true, TargetRef: target, Facts: map[string]any{"role": q.role, "role_max_ttl_s": role.Data.MaxTTL, "common_name": q.cn}}
		if prev == "" {
			pl.Changes = []provider.PlannedChange{{Action: "create", Type: "tls.certificate", ProviderRef: target, Detail: "issue " + q.cn + " from role " + q.role}}
			return pl, nil
		}
		pl.Facts["previous_serial"] = prev
		detail := "rotate " + q.cn + " (replaces " + prev + ")"
		if old, err := c.cert(ctx, prev); err == nil && old != nil {
			pl.Facts["previous_not_after"] = old.Cert.NotAfter.UTC().Format(time.RFC3339)
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "tls.certificate", ProviderRef: target, Detail: detail}}
		if q.revokePrev {
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "delete", Type: "tls.certificate", ProviderRef: root + "/cert/" + prev, Detail: "revoke the replaced certificate"})
			pl.Warnings = append(pl.Warnings, "the replaced certificate is revoked immediately; services that have not reloaded yet will fail TLS")
		}
		return pl, nil
	case "vaultpki.revoke_certificate":
		s := strings.ToLower(provider.StringParam(r.Params, "serial"))
		if !serialRe.MatchString(s) {
			return nil, provider.Business("serial must be the hex serial, for example 1a:2b:3c")
		}
		ci, err := c.cert(ctx, s)
		if err != nil {
			return nil, err
		}
		if ci == nil {
			return nil, provider.Business("certificate %s not found", s)
		}
		ref := root + "/cert/" + s
		if ci.RevokedAt > 0 {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "tls.certificate", ProviderRef: ref}}}, nil
		}
		return &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"common_name": ci.Cert.Subject.CommonName, "not_after": ci.Cert.NotAfter.UTC().Format(time.RFC3339)},
			Warnings: []string{"revocation is permanent"},
			Changes:  []provider.PlannedChange{{Action: "delete", Type: "tls.certificate", ProviderRef: ref, Detail: "revoke " + ci.Cert.Subject.CommonName}}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply issues, stores and optionally revokes, or revokes.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "vaultpki.issue_certificate":
		q, err := issueParams(r)
		if err != nil {
			return nil, err
		}
		prev, _, err := c.stored(ctx, q.path)
		if err != nil {
			return nil, err
		}
		body := map[string]any{"common_name": q.cn, "format": "pem"}
		if q.alt != "" {
			body["alt_names"] = q.alt
		}
		if q.ttl != "" {
			body["ttl"] = q.ttl
		}
		var iss struct {
			Data struct {
				Certificate  string   `json:"certificate"`
				PrivateKey   string   `json:"private_key"`
				CAChain      []string `json:"ca_chain"`
				IssuingCA    string   `json:"issuing_ca"`
				SerialNumber string   `json:"serial_number"`
				Expiration   int64    `json:"expiration"`
			} `json:"data"`
		}
		if _, err := c.c.Do(ctx, "POST", "/v1/"+c.mount+"/issue/"+q.role, body, &iss); err != nil {
			return nil, err
		}
		chain := iss.Data.CAChain
		if len(chain) == 0 && iss.Data.IssuingCA != "" {
			chain = []string{iss.Data.IssuingCA}
		}
		doc := map[string]any{"data": map[string]any{"certificate": iss.Data.Certificate, "private_key": iss.Data.PrivateKey, "ca_chain": strings.Join(chain, "\n"),
			"serial": iss.Data.SerialNumber, "previous_serial": prev, "common_name": q.cn, "issued_by": "aetherion"}}
		iss.Data.PrivateKey = ""
		if _, err := c.c.Do(ctx, "POST", "/v1/"+c.kv+"/data/"+q.path, doc, nil); err != nil {
			return nil, provider.Permanent("certificate "+iss.Data.SerialNumber+" was issued but could not be stored; revoke it", err)
		}
		out := []string{fmt.Sprintf("issued %s serial %s, expires %s, stored at %s/%s", q.cn, iss.Data.SerialNumber, time.Unix(iss.Data.Expiration, 0).UTC().Format(time.RFC3339), c.kv, q.path)}
		if q.revokePrev && prev != "" {
			if _, err := c.c.Do(ctx, "POST", "/v1/"+c.mount+"/revoke", map[string]any{"serial_number": prev}, nil); err != nil {
				return nil, err
			}
			out = append(out, "revoked previous certificate "+prev)
		}
		return &provider.ApplyResult{Applied: true, Output: out}, nil
	case "vaultpki.revoke_certificate":
		s := strings.ToLower(provider.StringParam(r.Params, "serial"))
		if !serialRe.MatchString(s) {
			return nil, provider.Business("serial is not valid")
		}
		if _, err := c.c.Do(ctx, "POST", "/v1/"+c.mount+"/revoke", map[string]any{"serial_number": s}, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"revoked " + s}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify reads Vault back: the stored certificate is the one Vault issued for the requested
// name, valid now, and the replaced one is revoked when asked; or the serial is revoked.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	res := &provider.VerifyResult{Outcome: provider.Verified}
	check := func(name string, ok bool, detail string) {
		res.Checks = append(res.Checks, provider.Check{Name: name, Passed: ok, Detail: detail})
		if !ok {
			res.Outcome = provider.VerifyFailed
		}
	}
	switch r.Operation {
	case "vaultpki.issue_certificate":
		q, err := issueParams(r)
		if err != nil {
			return nil, err
		}
		serial, prev, err := c.stored(ctx, q.path)
		if err != nil {
			return nil, err
		}
		if serial == "" {
			check("certificate stored at "+q.path, false, "")
			return res, nil
		}
		ci, err := c.cert(ctx, serial)
		if err != nil {
			return nil, err
		}
		check("stored certificate is known to the PKI mount", ci != nil, serial)
		if ci == nil {
			return res, nil
		}
		check("certificate names "+q.cn, strings.EqualFold(ci.Cert.Subject.CommonName, q.cn), ci.Cert.Subject.CommonName)
		check("certificate is valid now and not revoked", ci.RevokedAt == 0 && now.After(ci.Cert.NotBefore) && now.Before(ci.Cert.NotAfter), ci.Cert.NotAfter.UTC().Format(time.RFC3339))
		if q.revokePrev && prev != "" {
			old, err := c.cert(ctx, prev)
			if err != nil {
				return nil, err
			}
			check("replaced certificate "+prev+" is revoked", old != nil && old.RevokedAt > 0, "")
		}
	case "vaultpki.revoke_certificate":
		s := strings.ToLower(provider.StringParam(r.Params, "serial"))
		ci, err := c.cert(ctx, s)
		if err != nil {
			return nil, err
		}
		check("certificate "+s+" is revoked", ci != nil && ci.RevokedAt > 0, "")
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	return res, nil
}
