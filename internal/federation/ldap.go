package federation

// LDAP directories (CAP-TEN-010, CAP-INT-004): an organization can let its people sign in with
// their directory credentials. AETHERION binds with a read-only service account, finds exactly
// one user entry, binds as that user with the password given (never an empty password), reads
// group membership and maps groups to roles the same way OIDC does. Transport is LDAPS or
// StartTLS; plain LDAP is allowed only to a loopback address.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// LDAPConfig is an organization's directory.
type LDAPConfig struct {
	URL             string            `json:"url"`
	StartTLS        bool              `json:"start_tls"`
	CACert          string            `json:"ca_cert"`
	BindDN          string            `json:"bind_dn"`
	BindPasswordRef string            `json:"bind_password_ref"`
	UserBaseDN      string            `json:"user_base_dn"`
	UserFilter      string            `json:"user_filter"`
	EmailAttr       string            `json:"email_attr"`
	NameAttr        string            `json:"name_attr"`
	GroupBaseDN     string            `json:"group_base_dn"`
	GroupFilter     string            `json:"group_filter"`
	GroupNameAttr   string            `json:"group_name_attr"`
	GroupRoles      map[string]string `json:"group_roles"`
	DefaultRole     string            `json:"default_role"`
	JIT             *bool             `json:"jit"`
	Enabled         *bool             `json:"enabled"`
	UpdatedBy       string            `json:"updated_by,omitempty"`
	UpdatedAt       *time.Time        `json:"updated_at,omitempty"`
}

const (
	defaultUserFilter  = "(&(objectClass=inetOrgPerson)(|(uid={login})(mail={login})))"
	defaultGroupFilter = "(|(&(objectClass=groupOfNames)(member={dn}))(&(objectClass=groupOfUniqueNames)(uniqueMember={dn}))(&(objectClass=posixGroup)(memberUid={uid})))"
)

func dnValid(dn string) bool {
	_, err := ldap.ParseDN(dn)
	return err == nil && dn != ""
}

// PutLDAPConfig validates and stores the directory configuration.
func (s *Service) PutLDAPConfig(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in LDAPConfig) (*LDAPConfig, error) {
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Path != "" && u.Path != "/" {
		return nil, bad("url must be ldaps://host[:port] or ldap://host[:port]")
	}
	if u.Scheme == "ldap" && !in.StartTLS && !localHost(u.Host) {
		return nil, bad("plain LDAP would send passwords unencrypted: use ldaps:// or start_tls")
	}
	if in.CACert != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(in.CACert)) {
			return nil, bad("ca_cert must be PEM certificates")
		}
	}
	if !dnValid(in.BindDN) || in.BindPasswordRef == "" || !secrets.ValidRef(in.BindPasswordRef) {
		return nil, bad("bind_dn and bind_password_ref (a secret reference) are required")
	}
	if !dnValid(in.UserBaseDN) || (in.GroupBaseDN != "" && !dnValid(in.GroupBaseDN)) {
		return nil, bad("user_base_dn (and group_base_dn when set) must be DNs")
	}
	if in.UserFilter == "" {
		in.UserFilter = defaultUserFilter
	}
	if in.GroupFilter == "" {
		in.GroupFilter = defaultGroupFilter
	}
	for _, f := range []string{strings.ReplaceAll(in.UserFilter, "{login}", "x"), strings.NewReplacer("{dn}", "x", "{uid}", "x").Replace(in.GroupFilter)} {
		if _, err := ldap.CompileFilter(f); err != nil {
			return nil, bad("invalid filter: %v", err)
		}
	}
	if !strings.Contains(in.UserFilter, "{login}") {
		return nil, bad("user_filter must contain {login}")
	}
	if in.EmailAttr == "" {
		in.EmailAttr = "mail"
	}
	if in.NameAttr == "" {
		in.NameAttr = "cn"
	}
	if in.GroupNameAttr == "" {
		in.GroupNameAttr = "cn"
	}
	for g, r := range in.GroupRoles {
		if !slices.Contains(assignable, r) || g == "" {
			return nil, bad("group %q maps to role %q, which cannot be granted by a directory", g, r)
		}
	}
	if in.DefaultRole != "" && !slices.Contains(assignable, in.DefaultRole) {
		return nil, bad("default_role %q cannot be granted by a directory", in.DefaultRole)
	}
	if in.GroupRoles == nil {
		in.GroupRoles = map[string]string{}
	}
	jit, enabled := in.JIT == nil || *in.JIT, in.Enabled == nil || *in.Enabled
	gr, _ := json.Marshal(in.GroupRoles)
	if _, err := tx.Exec(ctx, `INSERT INTO idp_ldap (tenant_id, cell_id, url, start_tls, ca_cert, bind_dn, bind_password_ref, user_base_dn, user_filter, email_attr, name_attr,
		group_base_dn, group_filter, group_name_attr, group_roles, default_role, jit, enabled, updated_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
		ON CONFLICT (tenant_id) DO UPDATE SET url=EXCLUDED.url, start_tls=EXCLUDED.start_tls, ca_cert=EXCLUDED.ca_cert, bind_dn=EXCLUDED.bind_dn, bind_password_ref=EXCLUDED.bind_password_ref,
		user_base_dn=EXCLUDED.user_base_dn, user_filter=EXCLUDED.user_filter, email_attr=EXCLUDED.email_attr, name_attr=EXCLUDED.name_attr, group_base_dn=EXCLUDED.group_base_dn,
		group_filter=EXCLUDED.group_filter, group_name_attr=EXCLUDED.group_name_attr, group_roles=EXCLUDED.group_roles, default_role=EXCLUDED.default_role, jit=EXCLUDED.jit,
		enabled=EXCLUDED.enabled, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, in.URL, in.StartTLS, in.CACert, in.BindDN, in.BindPasswordRef, in.UserBaseDN, in.UserFilter, in.EmailAttr, in.NameAttr,
		in.GroupBaseDN, in.GroupFilter, in.GroupNameAttr, gr, in.DefaultRole, jit, enabled, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "ldap.config_updated", Target: "idp:ldap", Outcome: "success",
		Payload: map[string]any{"url": in.URL, "bind_dn": in.BindDN, "group_roles": in.GroupRoles, "default_role": in.DefaultRole, "jit": jit, "enabled": enabled}}); err != nil {
		return nil, err
	}
	return s.GetLDAPConfig(ctx, tx)
}

// GetLDAPConfig returns the directory configuration.
func (s *Service) GetLDAPConfig(ctx context.Context, tx pgx.Tx) (*LDAPConfig, error) {
	c := &LDAPConfig{}
	var jit, enabled bool
	var gr []byte
	err := tx.QueryRow(ctx, `SELECT url, start_tls, ca_cert, bind_dn, bind_password_ref, user_base_dn, user_filter, email_attr, name_attr, group_base_dn, group_filter,
		group_name_attr, group_roles, default_role, jit, enabled, updated_by, updated_at FROM idp_ldap`).
		Scan(&c.URL, &c.StartTLS, &c.CACert, &c.BindDN, &c.BindPasswordRef, &c.UserBaseDN, &c.UserFilter, &c.EmailAttr, &c.NameAttr, &c.GroupBaseDN, &c.GroupFilter,
			&c.GroupNameAttr, &gr, &c.DefaultRole, &jit, &enabled, &c.UpdatedBy, &c.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "LDAP is not configured"}
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(gr, &c.GroupRoles)
	c.JIT, c.Enabled = &jit, &enabled
	return c, nil
}

func (c *LDAPConfig) dial(ctx context.Context) (*ldap.Conn, error) {
	u, _ := url.Parse(c.URL)
	host := u.Hostname()
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if c.CACert != "" {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(c.CACert))
		tc.RootCAs = pool
	}
	d := &net.Dialer{Timeout: 10 * time.Second, Control: (&netguard.Policy{}).Control}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(tc))
	if err != nil {
		return nil, &Error{502, "directory unreachable: " + err.Error()}
	}
	conn.SetTimeout(10 * time.Second)
	if u.Scheme == "ldap" && c.StartTLS {
		if err := conn.StartTLS(tc); err != nil {
			conn.Close()
			return nil, &Error{502, "StartTLS failed: " + err.Error()}
		}
	}
	return conn, nil
}

// DirectoryUser is what the directory says about a person.
type DirectoryUser struct {
	DN     string   `json:"dn"`
	Email  string   `json:"email"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
	Role   string   `json:"role"`
}

var errNoUser = errors.New("no such directory user")

// lookup binds as the service account and finds exactly one user and their groups.
func (s *Service) lookup(ctx context.Context, tenant string, c *LDAPConfig, conn *ldap.Conn, login string) (*DirectoryUser, error) {
	pw, err := s.Secrets.Resolve(ctx, tenant, c.BindPasswordRef)
	if err != nil {
		return nil, &Error{502, "bind password could not be resolved"}
	}
	if err := conn.Bind(c.BindDN, pw); err != nil {
		return nil, &Error{502, "service bind failed: check bind_dn and its password"}
	}
	filter := strings.ReplaceAll(c.UserFilter, "{login}", ldap.EscapeFilter(login))
	res, err := conn.Search(ldap.NewSearchRequest(c.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter,
		[]string{c.EmailAttr, c.NameAttr, "uid", "memberOf"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, &Error{502, "user search failed: " + err.Error()}
	}
	if res == nil || len(res.Entries) == 0 {
		return nil, errNoUser
	}
	if len(res.Entries) > 1 {
		return nil, denied("the login matches more than one directory entry")
	}
	return c.resolve(conn, res.Entries[0])
}

// resolve reads one user entry's email, name and groups (memberOf and a group search) and
// maps the groups to a role.
func (c *LDAPConfig) resolve(conn *ldap.Conn, e *ldap.Entry) (*DirectoryUser, error) {
	du := &DirectoryUser{DN: e.DN, Email: identity.NormalizeEmail(e.GetAttributeValue(c.EmailAttr)), Name: e.GetAttributeValue(c.NameAttr)}
	seen := map[string]bool{}
	add := func(dn, name string) {
		for _, g := range []string{dn, name} {
			if g != "" && !seen[g] {
				seen[g] = true
				du.Groups = append(du.Groups, g)
			}
		}
	}
	for _, g := range e.GetAttributeValues("memberOf") {
		name := ""
		if d, err := ldap.ParseDN(g); err == nil && len(d.RDNs) > 0 && len(d.RDNs[0].Attributes) > 0 {
			name = d.RDNs[0].Attributes[0].Value
		}
		add(g, name)
	}
	if c.GroupBaseDN != "" {
		gf := strings.NewReplacer("{dn}", ldap.EscapeFilter(e.DN), "{uid}", ldap.EscapeFilter(e.GetAttributeValue("uid"))).Replace(c.GroupFilter)
		gr, err := conn.Search(ldap.NewSearchRequest(c.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, 10, false, gf, []string{c.GroupNameAttr}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil, &Error{502, "group search failed: " + err.Error()}
		}
		if gr != nil {
			for _, g := range gr.Entries {
				add(g.DN, g.GetAttributeValue(c.GroupNameAttr))
			}
		}
	}
	slices.Sort(du.Groups)
	du.Role = RoleFor(du.Groups, c.GroupRoles, c.DefaultRole)
	return du, nil
}

// TestLDAP looks a login up with the service account (no password) and shows the role it maps to.
func (s *Service) TestLDAP(ctx context.Context, tenantID, login string) (*DirectoryUser, error) {
	var c *LDAPConfig
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error { var err error; c, err = s.GetLDAPConfig(ctx, tx); return err }); err != nil {
		return nil, err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	du, err := s.lookup(ctx, tenantID, c, conn, login)
	if errors.Is(err, errNoUser) {
		return nil, &Error{404, "no directory entry matches this login"}
	}
	return du, err
}

// throttle limits failed directory logins per organization and login.
type throttle struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

var ldapThrottle = &throttle{m: map[string][]time.Time{}}

// MaxLDAPFailures within LDAPFailureWindow block further attempts for that login.
const (
	MaxLDAPFailures   = 5
	LDAPFailureWindow = 15 * time.Minute
)

func (t *throttle) blocked(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	keep := t.m[key][:0]
	for _, at := range t.m[key] {
		if now.Sub(at) < LDAPFailureWindow {
			keep = append(keep, at)
		}
	}
	t.m[key] = keep
	return len(keep) >= MaxLDAPFailures
}

func (t *throttle) fail(key string, now time.Time) {
	t.mu.Lock()
	t.m[key] = append(t.m[key], now)
	t.mu.Unlock()
}

func (t *throttle) reset(key string) {
	t.mu.Lock()
	delete(t.m, key)
	t.mu.Unlock()
}

// LDAPLogin authenticates against the organization's directory and returns a session token.
func (s *Service) LDAPLogin(ctx context.Context, orgSlug, login, password, code, userAgent, ip string) (string, *identity.User, error) {
	login = strings.TrimSpace(login)
	if login == "" || password == "" || len(login) > 256 || len(password) > 1024 {
		return "", nil, &Error{401, "invalid username or password"}
	}
	o, err := s.orgBySlug(ctx, orgSlug)
	if err != nil {
		return "", nil, &Error{401, "invalid username or password"}
	}
	key := o.id + "\x00" + strings.ToLower(login)
	if ldapThrottle.blocked(key, s.now()) {
		return "", nil, &Error{429, "too many failed attempts for this login; try again later"}
	}
	var c *LDAPConfig
	if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error { var err error; c, err = s.GetLDAPConfig(ctx, tx); return err }); err != nil {
		return "", nil, &Error{401, "invalid username or password"}
	}
	if !*c.Enabled {
		return "", nil, &Error{401, "invalid username or password"}
	}
	fail := func(reason string, err error) (string, *identity.User, error) {
		ldapThrottle.fail(key, s.now())
		_ = s.refuseLDAP(ctx, o.id, o.cell, login, reason)
		return "", nil, err
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	du, err := s.lookup(ctx, o.id, c, conn, login)
	switch {
	case errors.Is(err, errNoUser):
		return fail("no directory entry", &Error{401, "invalid username or password"})
	case err != nil:
		var fe *Error
		if errors.As(err, &fe) && fe.Code == 403 {
			return fail(fe.Msg, &Error{401, "invalid username or password"})
		}
		return "", nil, err
	}
	if err := conn.Bind(du.DN, password); err != nil {
		return fail("wrong password", &Error{401, "invalid username or password"})
	}
	if du.Email == "" {
		return fail("directory entry has no "+c.EmailAttr, denied("your directory entry has no email address"))
	}
	if du.Role == "" {
		return fail("no mapped group", denied("none of your directory groups gives access to this organization"))
	}
	var token string
	var user *identity.User
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		u, created, err := s.Identity.EnsureFederatedUser(ctx, tx, du.Email, du.Name, *c.JIT)
		if err != nil {
			if errors.Is(err, identity.ErrInvalidCredentials) {
				return denied("no account exists for %s and just-in-time provisioning is off", du.Email)
			}
			if errors.Is(err, identity.ErrDisabled) {
				return denied("this account is disabled")
			}
			return err
		}
		second, err := s.Identity.SignInCode(ctx, tx, u.ID, code)
		if err != nil {
			return err
		}
		role := du.Role
		var cur string
		_ = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, o.id, u.ID).Scan(&cur)
		switch {
		case cur == "owner":
			role = "owner"
		case cur != "" && len(c.GroupRoles) == 0:
			role = cur
		case cur == "" && !*c.JIT:
			return denied("you are not a member of this organization and just-in-time provisioning is off")
		}
		if cur != role {
			if _, err := tx.Exec(ctx, `INSERT INTO memberships(tenant_id,cell_id,user_id,role) VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role`, o.id, o.cell, u.ID, role); err != nil {
				return err
			}
		}
		if token, err = s.Identity.IssueSession(ctx, tx, identity.SessionInput{UserID: u.ID, SecondFactor: second, SSOTenantID: o.id, Directory: true, UserAgent: userAgent, IP: ip, TTL: s.SessionTTL}); err != nil {
			return err
		}
		u.PlatformAdmin = false // as this session sees it
		user = u
		_, err = audit.Append(ctx, tx, o.id, o.cell, audit.Entry{Actor: "user:" + du.Email, ActorKind: "user", Action: "auth.ldap_login", Target: "user:" + u.ID, Outcome: "success",
			Payload: map[string]any{"dn": du.DN, "role": role, "previous_role": cur, "user_created": created, "groups": len(du.Groups), "ip": ip}})
		return err
	})
	if errors.Is(err, identity.ErrWrongCode) {
		return fail("wrong second-factor code", err)
	}
	if err != nil {
		var fe *Error
		if errors.As(err, &fe) {
			_ = s.refuseLDAP(ctx, o.id, o.cell, login, fe.Msg)
		}
		return "", nil, err
	}
	ldapThrottle.reset(key)
	return token, user, nil
}

func (s *Service) refuseLDAP(ctx context.Context, tenant, cell, login, reason string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		_, e := audit.Append(ctx, tx, tenant, cell, audit.Entry{Actor: "user:" + login, ActorKind: "user", Action: "auth.ldap_login", Target: "idp:ldap", Outcome: "denied",
			Payload: map[string]any{"reason": reason}})
		return e
	})
}
