package federation

// SAML 2.0 single sign-on (CAP-TEN-009, CAP-INT-003). AETHERION is the service provider:
// SP-initiated sign-in only (HTTP-Redirect AuthnRequest, HTTP-POST Response). An assertion is
// accepted only when it is signed by a certificate in the IdP metadata an admin pasted, answers a
// request this organization issued in the last 10 minutes (RelayState is single-use), is addressed
// to this organization's ACS URL and audience, and has not been seen before. IdP-initiated
// sign-in, encrypted assertions and single logout are not supported.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
)

// SAMLConfig is an organization's SAML identity provider.
type SAMLConfig struct {
	IdPMetadata     string            `json:"idp_metadata"`
	IdPEntityID     string            `json:"idp_entity_id,omitempty"`
	EmailAttribute  string            `json:"email_attribute"`
	NameAttribute   string            `json:"name_attribute"`
	GroupsAttribute string            `json:"groups_attribute"`
	GroupRoles      map[string]string `json:"group_roles"`
	DefaultRole     string            `json:"default_role"`
	AllowedDomains  []string          `json:"allowed_domains"`
	JIT             *bool             `json:"jit"`
	Enabled         *bool             `json:"enabled"`
	UpdatedBy       string            `json:"updated_by,omitempty"`
	UpdatedAt       *time.Time        `json:"updated_at,omitempty"`
}

// SAMLEndpoints are the service-provider URLs for one organization.
type SAMLEndpoints struct {
	EntityID string `json:"entity_id"` // = metadata URL
	ACSURL   string `json:"acs_url"`
}

// SAMLEndpointsFor derives the SP endpoints from the public base URL.
func SAMLEndpointsFor(base, orgSlug string) SAMLEndpoints {
	p := strings.TrimRight(base, "/") + "/api/v1/auth/saml/" + url.PathEscape(orgSlug)
	return SAMLEndpoints{EntityID: p + "/metadata", ACSURL: p + "/acs"}
}

func parseIdPMetadata(raw string) (*saml.EntityDescriptor, error) {
	if len(raw) > 1<<20 {
		return nil, bad("idp_metadata is larger than 1 MiB")
	}
	md := &saml.EntityDescriptor{}
	if err := xml.Unmarshal([]byte(raw), md); err != nil {
		// Some IdPs wrap the descriptor in an EntitiesDescriptor.
		var all saml.EntitiesDescriptor
		if err2 := xml.Unmarshal([]byte(raw), &all); err2 != nil || len(all.EntityDescriptors) != 1 {
			return nil, bad("idp_metadata is not SAML metadata: %v", err)
		}
		md = &all.EntityDescriptors[0]
	}
	if md.EntityID == "" || len(md.IDPSSODescriptors) == 0 {
		return nil, bad("idp_metadata has no IDPSSODescriptor")
	}
	var redirect, signing bool
	for _, d := range md.IDPSSODescriptors {
		for _, s := range d.SingleSignOnServices {
			if s.Binding == saml.HTTPRedirectBinding && s.Location != "" {
				redirect = true
			}
		}
		for _, k := range d.KeyDescriptors {
			if (k.Use == "" || k.Use == "signing") && len(k.KeyInfo.X509Data.X509Certificates) > 0 {
				signing = true
			}
		}
	}
	if !redirect {
		return nil, bad("idp_metadata has no HTTP-Redirect SingleSignOnService")
	}
	if !signing {
		return nil, bad("idp_metadata has no signing certificate")
	}
	return md, nil
}

// PutSAMLConfig validates and stores the SAML configuration.
func (s *Service) PutSAMLConfig(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in SAMLConfig) (*SAMLConfig, error) {
	md, err := parseIdPMetadata(in.IdPMetadata)
	if err != nil {
		return nil, err
	}
	if in.EmailAttribute == "" {
		in.EmailAttribute = "mail"
	}
	if in.NameAttribute == "" {
		in.NameAttribute = "cn"
	}
	if in.GroupsAttribute == "" {
		in.GroupsAttribute = "groups"
	}
	if in.GroupRoles == nil {
		in.GroupRoles = map[string]string{}
	}
	for g, r := range in.GroupRoles {
		if g == "" || !slices.Contains(assignable, r) {
			return nil, bad("group %q maps to %q; roles are %s", g, r, strings.Join(assignable, ", "))
		}
	}
	if in.DefaultRole != "" && !slices.Contains(assignable, in.DefaultRole) {
		return nil, bad("default_role must be empty or one of %s", strings.Join(assignable, ", "))
	}
	for i, d := range in.AllowedDomains {
		in.AllowedDomains[i] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
	}
	if in.AllowedDomains == nil {
		in.AllowedDomains = []string{}
	}
	jit, enabled := in.JIT == nil || *in.JIT, in.Enabled == nil || *in.Enabled
	gr, _ := json.Marshal(in.GroupRoles)
	if _, err := tx.Exec(ctx, `INSERT INTO saml_configs (tenant_id, cell_id, idp_metadata, idp_entity_id, email_attribute, name_attribute, groups_attribute, group_roles, default_role, allowed_domains, jit, enabled, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (tenant_id) DO UPDATE SET idp_metadata=EXCLUDED.idp_metadata, idp_entity_id=EXCLUDED.idp_entity_id, email_attribute=EXCLUDED.email_attribute,
		  name_attribute=EXCLUDED.name_attribute, groups_attribute=EXCLUDED.groups_attribute, group_roles=EXCLUDED.group_roles, default_role=EXCLUDED.default_role,
		  allowed_domains=EXCLUDED.allowed_domains, jit=EXCLUDED.jit, enabled=EXCLUDED.enabled, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, in.IdPMetadata, md.EntityID, in.EmailAttribute, in.NameAttribute, in.GroupsAttribute, gr, in.DefaultRole, in.AllowedDomains, jit, enabled, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.sso_configured", Target: "idp:saml", Outcome: "success",
		Payload: map[string]any{"idp_entity_id": md.EntityID, "group_roles": in.GroupRoles, "default_role": in.DefaultRole, "jit": jit, "enabled": enabled}}); err != nil {
		return nil, err
	}
	return s.GetSAMLConfig(ctx, tx)
}

// GetSAMLConfig returns the configuration, or a 404 error.
func (s *Service) GetSAMLConfig(ctx context.Context, tx pgx.Tx) (*SAMLConfig, error) {
	c := &SAMLConfig{}
	var jit, enabled bool
	var gr []byte
	err := tx.QueryRow(ctx, `SELECT idp_metadata, idp_entity_id, email_attribute, name_attribute, groups_attribute, group_roles, default_role, allowed_domains, jit, enabled, updated_by, updated_at FROM saml_configs`).
		Scan(&c.IdPMetadata, &c.IdPEntityID, &c.EmailAttribute, &c.NameAttribute, &c.GroupsAttribute, &gr, &c.DefaultRole, &c.AllowedDomains, &jit, &enabled, &c.UpdatedBy, &c.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "SAML single sign-on is not configured"}
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(gr, &c.GroupRoles)
	c.JIT, c.Enabled = &jit, &enabled
	return c, nil
}

// DeleteSAMLConfig removes the SAML configuration.
func (s *Service) DeleteSAMLConfig(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM saml_configs`)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return &Error{404, "SAML single sign-on is not configured"}
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.sso_removed", Target: "idp:saml", Outcome: "success"})
	return err
}

func (s *Service) samlFor(ctx context.Context, orgSlug, base string) (*orgRow, *SAMLConfig, *saml.ServiceProvider, error) {
	o, err := s.orgBySlug(ctx, orgSlug)
	if err != nil {
		return nil, nil, nil, err
	}
	var cfg *SAMLConfig
	if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error { var err error; cfg, err = s.GetSAMLConfig(ctx, tx); return err }); err != nil {
		return nil, nil, nil, err
	}
	md, err := parseIdPMetadata(cfg.IdPMetadata)
	if err != nil {
		return nil, nil, nil, err
	}
	ep := SAMLEndpointsFor(base, orgSlug)
	mdURL, _ := url.Parse(ep.EntityID)
	acsURL, _ := url.Parse(ep.ACSURL)
	sp := &saml.ServiceProvider{
		EntityID:             ep.EntityID,
		MetadataURL:          *mdURL,
		AcsURL:               *acsURL,
		IDPMetadata:          md,
		AuthnNameIDFormat:    saml.EmailAddressNameIDFormat,
		AllowIDPInitiated:    false,
		RejectSHA1Signatures: true,
		ReplayCache:          &replayCache{s: s, tenant: o.id},
	}
	return o, cfg, sp, nil
}

// SAMLMetadata returns the service provider metadata XML for the organization.
func (s *Service) SAMLMetadata(ctx context.Context, orgSlug, base string) ([]byte, error) {
	_, _, sp, err := s.samlFor(ctx, orgSlug, base)
	if err != nil {
		return nil, err
	}
	return xml.MarshalIndent(sp.Metadata(), "", "  ")
}

// SAMLStart returns the IdP URL (HTTP-Redirect binding) to send the browser to.
func (s *Service) SAMLStart(ctx context.Context, orgSlug, base, appRedirect, browser string) (string, error) {
	o, cfg, sp, err := s.samlFor(ctx, orgSlug, base)
	if err != nil {
		return "", err
	}
	if !*cfg.Enabled {
		return "", denied("single sign-on is disabled for this organization")
	}
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", &Error{502, err.Error()}
	}
	state := random(32)
	if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
		_, _ = tx.Exec(ctx, `DELETE FROM saml_requests WHERE expires_at < now()`)
		_, err := tx.Exec(ctx, `INSERT INTO saml_requests (state_hash, tenant_id, cell_id, request_id, redirect, expires_at, browser_hash) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			hash(state), o.id, o.cell, req.ID, safeRedirect(appRedirect), s.now().Add(10*time.Minute), hash(browser))
		return err
	}); err != nil {
		return "", err
	}
	u, err := req.Redirect(state, sp)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// SAMLACS verifies the IdP's POSTed response and returns a one-time code.
func (s *Service) SAMLACS(ctx context.Context, r *http.Request, orgSlug, base string) (*Result, error) {
	if err := r.ParseForm(); err != nil {
		return nil, bad("invalid form")
	}
	state := r.PostForm.Get("RelayState")
	if state == "" || r.PostForm.Get("SAMLResponse") == "" {
		return nil, bad("missing SAMLResponse or RelayState (IdP-initiated sign-in is not supported)")
	}
	o, cfg, sp, err := s.samlFor(ctx, orgSlug, base)
	if err != nil {
		return nil, err
	}
	var requestID, redirect string
	var browser []byte
	var expires time.Time
	err = s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `DELETE FROM saml_requests WHERE state_hash=$1 RETURNING request_id, redirect, expires_at, browser_hash`, hash(state)).Scan(&requestID, &redirect, &expires, &browser)
	})
	if err != nil || s.now().After(expires) {
		return nil, bad("sign-in expired or was already used; start again")
	}
	if !*cfg.Enabled {
		return nil, s.refuseAs(ctx, "saml", o.id, o.cell, "", denied("single sign-on is disabled for this organization"))
	}
	// crewjam/saml checks the destination against the URL it was received on; behind a proxy that
	// is the public ACS URL, which the Request may not show.
	acs, _ := url.Parse(SAMLEndpointsFor(base, orgSlug).ACSURL)
	r2 := r.Clone(ctx)
	r2.URL, r2.Host = acs, acs.Host
	a, err := sp.ParseResponse(r2, []string{requestID})
	if err != nil {
		reason := err.Error()
		var ire *saml.InvalidResponseError
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			reason = ire.PrivateErr.Error()
		}
		if errors.Is(err, saml.ErrAssertionReplayed) || strings.Contains(reason, saml.ErrAssertionReplayed.Error()) {
			reason = "assertion has already been used"
		}
		return nil, s.refuseAs(ctx, "saml", o.id, o.cell, "", denied("the SAML response was rejected: %s", reason))
	}
	attrs := samlAttributes(a)
	email := first(attrs[cfg.EmailAttribute])
	subject := ""
	if a.Subject != nil && a.Subject.NameID != nil {
		subject = a.Subject.NameID.Value
		if email == "" && (a.Subject.NameID.Format == string(saml.EmailAddressNameIDFormat) || strings.Contains(subject, "@")) {
			email = subject
		}
	}
	issuer := cfg.IdPEntityID
	return s.admit(ctx, login{tenant: o.id, cell: o.cell, kind: "saml", issuer: issuer, subject: subject, email: email, name: first(attrs[cfg.NameAttribute]),
		groups: attrs[cfg.GroupsAttribute], groupRoles: cfg.GroupRoles, defaultRole: cfg.DefaultRole, allowedDomains: cfg.AllowedDomains, jit: *cfg.JIT, browser: browser}, redirect)
}

// samlAttributes indexes attribute values by both Name and FriendlyName.
func samlAttributes(a *saml.Assertion) map[string][]string {
	out := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vals []string
			for _, v := range at.Values {
				if v.Value != "" {
					vals = append(vals, v.Value)
				}
			}
			for _, k := range []string{at.Name, at.FriendlyName} {
				if k != "" {
					out[k] = append(out[k], vals...)
				}
			}
		}
	}
	return out
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// replayCache records consumed assertion IDs in PostgreSQL so a captured response cannot be
// replayed, across restarts and replicas.
type replayCache struct {
	s      *Service
	tenant string
}

func (c *replayCache) Consume(assertionID string, expiresAt time.Time) error {
	ctx := context.Background()
	return c.s.DB.InTenant(ctx, c.tenant, func(tx pgx.Tx) error {
		_, _ = tx.Exec(ctx, `DELETE FROM saml_assertions_seen WHERE expires_at < now()`)
		tag, err := tx.Exec(ctx, `INSERT INTO saml_assertions_seen (assertion_hash, tenant_id, expires_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
			hash(assertionID), c.tenant, expiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return saml.ErrAssertionReplayed
		}
		return nil
	})
}
