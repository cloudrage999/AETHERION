// Package federation connects organizations to their identity providers: OpenID Connect
// single sign-on with group-to-role mapping (CAP-TEN-008, CAP-INT-001/002) and SCIM 2.0
// provisioning and deprovisioning (CAP-TEN-011, CAP-INT-005).
package federation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/secrets"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error    { return &Error{400, fmt.Sprintf(f, a...)} }
func denied(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }

// Service wires federation.
type Service struct {
	DB         *db.DB
	Identity   *identity.Service
	Secrets    *secrets.Service
	Provider   *Provider
	SessionTTL time.Duration
	Log        *slog.Logger
	Now        func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) provider() *Provider {
	if s.Provider == nil {
		s.Provider = &Provider{}
	}
	return s.Provider
}

func hash(v string) []byte {
	h := sha256.Sum256([]byte(v))
	return h[:]
}

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// assignable are the roles an identity provider may grant, most privileged first. Owner is
// never granted through federation.
var assignable = []string{"admin", "operator", "approver", "developer", "auditor", "viewer"}

// Config is an organization's OIDC provider.
type Config struct {
	Issuer          string            `json:"issuer"`
	ClientID        string            `json:"client_id"`
	ClientSecretRef string            `json:"client_secret_ref"`
	Scopes          []string          `json:"scopes"`
	GroupsClaim     string            `json:"groups_claim"`
	GroupRoles      map[string]string `json:"group_roles"`
	DefaultRole     string            `json:"default_role"` // "" = only mapped groups get in
	AllowedDomains  []string          `json:"allowed_domains"`
	JIT             *bool             `json:"jit"`
	Enabled         *bool             `json:"enabled"`
	UpdatedBy       string            `json:"updated_by,omitempty"`
	UpdatedAt       *time.Time        `json:"updated_at,omitempty"`
}

func localHost(h string) bool {
	host, _, err := net.SplitHostPort(h)
	if err != nil {
		host = h
	}
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// PutConfig validates and stores the OIDC configuration.
func (s *Service) PutConfig(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Config) (*Config, error) {
	u, err := url.Parse(in.Issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && localHost(u.Host))) {
		return nil, bad("issuer must be an https URL")
	}
	if strings.TrimSpace(in.ClientID) == "" {
		return nil, bad("client_id is required")
	}
	if in.ClientSecretRef == "" || !secrets.ValidRef(in.ClientSecretRef) {
		return nil, bad("client_secret_ref must be a secret reference")
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{"openid", "email", "profile"}
	}
	if !slices.Contains(in.Scopes, "openid") {
		return nil, bad("scopes must include openid")
	}
	if in.GroupsClaim == "" {
		in.GroupsClaim = "groups"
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
	if _, err := tx.Exec(ctx, `INSERT INTO idp_configs (tenant_id, cell_id, issuer, client_id, client_secret_ref, scopes, groups_claim, group_roles, default_role, allowed_domains, jit, enabled, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (tenant_id) DO UPDATE SET issuer=EXCLUDED.issuer, client_id=EXCLUDED.client_id, client_secret_ref=EXCLUDED.client_secret_ref, scopes=EXCLUDED.scopes,
		  groups_claim=EXCLUDED.groups_claim, group_roles=EXCLUDED.group_roles, default_role=EXCLUDED.default_role, allowed_domains=EXCLUDED.allowed_domains,
		  jit=EXCLUDED.jit, enabled=EXCLUDED.enabled, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, strings.TrimRight(in.Issuer, "/"), in.ClientID, in.ClientSecretRef, in.Scopes, in.GroupsClaim, gr, in.DefaultRole, in.AllowedDomains, jit, enabled, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.sso_configured", Target: "idp:oidc", Outcome: "success",
		Payload: map[string]any{"issuer": in.Issuer, "client_id": in.ClientID, "group_roles": in.GroupRoles, "default_role": in.DefaultRole, "jit": jit, "enabled": enabled}}); err != nil {
		return nil, err
	}
	return s.GetConfig(ctx, tx)
}

// GetConfig returns the configuration, or a 404 error.
func (s *Service) GetConfig(ctx context.Context, tx pgx.Tx) (*Config, error) {
	c := &Config{}
	var jit, enabled bool
	var gr []byte
	err := tx.QueryRow(ctx, `SELECT issuer, client_id, client_secret_ref, scopes, groups_claim, group_roles, default_role, allowed_domains, jit, enabled, updated_by, updated_at FROM idp_configs`).
		Scan(&c.Issuer, &c.ClientID, &c.ClientSecretRef, &c.Scopes, &c.GroupsClaim, &gr, &c.DefaultRole, &c.AllowedDomains, &jit, &enabled, &c.UpdatedBy, &c.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "single sign-on is not configured"}
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(gr, &c.GroupRoles)
	c.JIT, c.Enabled = &jit, &enabled
	return c, nil
}

// RoleFor maps a user's groups to a role: the most privileged mapped role, else the default.
func RoleFor(groups []string, mapping map[string]string, def string) string {
	best := -1
	for _, g := range groups {
		if r, ok := mapping[g]; ok {
			if i := slices.Index(assignable, r); i >= 0 && (best < 0 || i < best) {
				best = i
			}
		}
	}
	if best >= 0 {
		return assignable[best]
	}
	return def
}

// ---- sign-in flow ----

type orgRow struct{ id, cell string }

func (s *Service) orgBySlug(ctx context.Context, slug string) (*orgRow, error) {
	o := &orgRow{}
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text, cell_id FROM organizations WHERE slug=$1`, slug).Scan(&o.id, &o.cell)
	})
	if err != nil {
		return nil, &Error{404, "single sign-on is not configured"}
	}
	return o, nil
}

func safeRedirect(r string) string {
	if r == "" || !strings.HasPrefix(r, "/") || strings.HasPrefix(r, "//") || strings.Contains(r, "\\") {
		return "/"
	}
	return r
}

// Start returns the identity provider URL to send the browser to.
func (s *Service) Start(ctx context.Context, orgSlug, callbackURL, appRedirect, browser string) (string, error) {
	o, err := s.orgBySlug(ctx, orgSlug)
	if err != nil {
		return "", err
	}
	var cfg *Config
	if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error { var err error; cfg, err = s.GetConfig(ctx, tx); return err }); err != nil {
		return "", err
	}
	if !*cfg.Enabled {
		return "", denied("single sign-on is disabled for this organization")
	}
	d, _, err := s.provider().Discover(ctx, cfg.Issuer, false)
	if err != nil {
		return "", &Error{502, err.Error()}
	}
	state, nonce, verifier := random(32), random(16), random(32)
	if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
		_, _ = tx.Exec(ctx, `DELETE FROM idp_states WHERE expires_at < now()`)
		_, err := tx.Exec(ctx, `INSERT INTO idp_states (state_hash, tenant_id, cell_id, nonce, verifier, redirect, expires_at, browser_hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			hash(state), o.id, o.cell, nonce, verifier, safeRedirect(appRedirect), s.now().Add(10*time.Minute), hash(browser))
		return err
	}); err != nil {
		return "", err
	}
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {cfg.ClientID}, "redirect_uri": {callbackURL}, "scope": {strings.Join(cfg.Scopes, " ")},
		"state": {state}, "nonce": {nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	sep := "?"
	if strings.Contains(d.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return d.AuthorizationEndpoint + sep + q.Encode(), nil
}

// Result is the outcome of a completed sign-in.
type Result struct {
	Redirect string
	Code     string // one-time code the web app exchanges for a session
}

// Callback completes the authorization code flow and returns a one-time code.
func (s *Service) Callback(ctx context.Context, state, code, callbackURL string) (*Result, error) {
	if state == "" || code == "" {
		return nil, bad("missing state or code")
	}
	var tenant, cell, nonce, verifier, redirect string
	var browser []byte
	var expires time.Time
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `DELETE FROM idp_states WHERE state_hash=$1 RETURNING tenant_id::text, cell_id, nonce, verifier, redirect, expires_at, browser_hash`, hash(state)).
			Scan(&tenant, &cell, &nonce, &verifier, &redirect, &expires, &browser)
	})
	if err != nil || s.now().After(expires) {
		return nil, bad("sign-in expired or was already used; start again")
	}
	var cfg *Config
	if err := s.DB.InTenant(ctx, tenant, func(tx pgx.Tx) error { var err error; cfg, err = s.GetConfig(ctx, tx); return err }); err != nil {
		return nil, err
	}
	d, keys, err := s.provider().Discover(ctx, cfg.Issuer, false)
	if err != nil {
		return nil, &Error{502, err.Error()}
	}
	secret, err := s.Secrets.Resolve(ctx, tenant, cfg.ClientSecretRef)
	if err != nil {
		return nil, &Error{502, "client secret could not be resolved"}
	}
	idToken, err := s.exchangeCode(ctx, d.TokenEndpoint, cfg.ClientID, secret, code, callbackURL, verifier)
	if err != nil {
		return nil, s.refuse(ctx, tenant, cell, "", err)
	}
	claims, err := VerifyIDToken(idToken, keys, cfg.Issuer, cfg.ClientID, nonce, s.now())
	if errors.Is(err, errUnknownKey) {
		if _, keys, err = s.provider().Discover(ctx, cfg.Issuer, true); err == nil {
			claims, err = VerifyIDToken(idToken, keys, cfg.Issuer, cfg.ClientID, nonce, s.now())
		}
	}
	if err != nil {
		return nil, s.refuse(ctx, tenant, cell, "", denied("%s", err.Error()))
	}
	if claims.EmailVerified != nil && !*claims.EmailVerified {
		return nil, s.refuse(ctx, tenant, cell, identity.NormalizeEmail(claims.Email), denied("the identity provider says this email is not verified"))
	}
	name := claims.Name
	if name == "" {
		name = claims.PreferredUser
	}
	return s.admit(ctx, login{tenant: tenant, cell: cell, kind: "oidc", issuer: cfg.Issuer, subject: claims.Subject, email: claims.Email, name: name,
		groups: claims.Groups(cfg.GroupsClaim), groupRoles: cfg.GroupRoles, defaultRole: cfg.DefaultRole, allowedDomains: cfg.AllowedDomains, jit: *cfg.JIT, browser: browser}, redirect)
}

// login is a verified identity from an identity provider, with the organization's admission rules.
type login struct {
	tenant, cell, kind, issuer, subject, email, name string
	groups                                           []string
	groupRoles                                       map[string]string
	defaultRole                                      string
	allowedDomains                                   []string
	jit                                              bool
	browser                                          []byte // hash of the cookie of the browser that started
}

// admit applies the organization's rules to a verified identity (domain allow-list, group-to-role
// mapping, just-in-time provisioning) and returns a one-time code. Shared by OIDC and SAML.
func (s *Service) admit(ctx context.Context, l login, redirect string) (*Result, error) {
	tenant, cell := l.tenant, l.cell
	email := identity.NormalizeEmail(l.email)
	if email == "" {
		return nil, s.refuseAs(ctx, l.kind, tenant, cell, l.subject, denied("the identity provider sent no email"))
	}
	if len(l.allowedDomains) > 0 && !slices.Contains(l.allowedDomains, email[strings.LastIndex(email, "@")+1:]) {
		return nil, s.refuseAs(ctx, l.kind, tenant, cell, email, denied("email domain is not allowed for this organization"))
	}
	groups := l.groups
	role := RoleFor(groups, l.groupRoles, l.defaultRole)
	if role == "" {
		return nil, s.refuseAs(ctx, l.kind, tenant, cell, email, denied("none of your groups gives access to this organization"))
	}
	oneTime := random(32)
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		u, created, err := s.Identity.EnsureFederatedUser(ctx, tx, email, l.name, l.jit)
		if err != nil {
			if errors.Is(err, identity.ErrInvalidCredentials) {
				return denied("no account exists for %s and just-in-time provisioning is off", email)
			}
			if errors.Is(err, identity.ErrDisabled) {
				return denied("this account is disabled")
			}
			return err
		}
		var cur string
		_ = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenant, u.ID).Scan(&cur)
		switch {
		case cur == "owner":
			role = "owner" // an owner is never demoted by the identity provider
		case cur != "" && len(l.groupRoles) == 0:
			role = cur // no group mapping: keep the role set in AETHERION
		case cur == "" && !l.jit:
			return denied("you are not a member of this organization and just-in-time provisioning is off")
		}
		if cur != role {
			if _, err := tx.Exec(ctx, `INSERT INTO memberships(tenant_id,cell_id,user_id,role) VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role`, tenant, cell, u.ID, role); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO idp_codes (code_hash, tenant_id, cell_id, user_id, expires_at, browser_hash) VALUES ($1,$2,$3,$4,$5,$6)`, hash(oneTime), tenant, cell, u.ID, s.now().Add(2*time.Minute), l.browser); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, tenant, cell, audit.Entry{Actor: "user:" + email, ActorKind: "user", Action: "auth.sso_login", Target: "user:" + u.ID, Outcome: "success",
			Payload: map[string]any{"protocol": l.kind, "issuer": l.issuer, "subject": l.subject, "role": role, "previous_role": cur, "user_created": created, "groups": len(groups)}})
		return err
	})
	if err != nil {
		var fe *Error
		if errors.As(err, &fe) {
			return nil, s.refuseAs(ctx, l.kind, tenant, cell, email, err)
		}
		return nil, err
	}
	return &Result{Redirect: redirect, Code: oneTime}, nil
}

func (s *Service) refuse(ctx context.Context, tenant, cell, who string, err error) error {
	return s.refuseAs(ctx, "oidc", tenant, cell, who, err)
}

func (s *Service) refuseAs(ctx context.Context, kind, tenant, cell, who string, err error) error {
	_ = s.DB.System(ctx, func(tx pgx.Tx) error {
		_, e := audit.Append(ctx, tx, tenant, cell, audit.Entry{Actor: "user:" + who, ActorKind: "user", Action: "auth.sso_login", Target: "idp:" + kind, Outcome: "denied", Payload: map[string]any{"reason": err.Error()}})
		return e
	})
	return err
}

func (s *Service) exchangeCode(ctx context.Context, endpoint, clientID, secret, code, callbackURL, verifier string) (string, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callbackURL}, "code_verifier": {verifier}, "client_id": {clientID}}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	resp, err := s.provider().client().Do(req)
	if err != nil {
		return "", &Error{502, "token endpoint: " + err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != 200 || out.IDToken == "" {
		msg := out.Error
		if out.Desc != "" {
			msg += ": " + out.Desc
		}
		return "", denied("the identity provider refused the code (%s)", strings.TrimSpace(msg))
	}
	return out.IDToken, nil
}

// Exchange turns a one-time code into a session token. browser is the cookie set when the sign-in
// started: a code sent to somebody else's browser signs nobody in.
func (s *Service) Exchange(ctx context.Context, code, browser, userAgent, ip string) (string, *identity.User, error) {
	var token string
	var userID, tenantID string
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		var expires time.Time
		var started []byte
		err := tx.QueryRow(ctx, `UPDATE idp_codes SET used_at=now() WHERE code_hash=$1 AND used_at IS NULL RETURNING user_id::text, tenant_id::text, expires_at, browser_hash`, hash(code)).Scan(&userID, &tenantID, &expires, &started)
		if err == nil && (browser == "" || subtle.ConstantTimeCompare(started, hash(browser)) != 1) {
			return &Error{401, "this sign-in was started in another browser; start again here"}
		}
		if err != nil || s.now().After(expires) {
			return &Error{401, "sign-in code is invalid or expired"}
		}
		token, err = s.Identity.IssueSession(ctx, tx, identity.SessionInput{UserID: userID, SSOTenantID: tenantID, UserAgent: userAgent, IP: ip, TTL: s.SessionTTL})
		return err
	})
	if err != nil {
		return "", nil, err
	}
	var u *identity.User
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		u = &identity.User{}
		return tx.QueryRow(ctx, `SELECT id,email,display_name,is_platform_admin,created_at,last_login_at FROM users WHERE id=$1`, userID).
			Scan(&u.ID, &u.Email, &u.DisplayName, &u.PlatformAdmin, &u.CreatedAt, &u.LastLoginAt)
	})
	u.PlatformAdmin = false // as this session sees it
	return token, u, err
}
