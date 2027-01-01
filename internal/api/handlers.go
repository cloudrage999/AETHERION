package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authority"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/quota"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/internal/tenancy"
	"github.com/aetherion/aetherion/internal/workflow"
)

// ---- auth ----

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	account, ip := identity.NormalizeEmail(in.Email), httpx.ClientIP(r)
	if err := s.Identity.SignInAllowed(r.Context(), account, ip); err != nil {
		var te *identity.ThrottledError
		if errors.As(err, &te) {
			w.Header().Set("Retry-After", strconv.Itoa(int(te.Wait.Seconds())+1))
			err = httpx.Errorf(429, "sign_in_delayed", "%s", te.Error())
		}
		httpx.Fail(w, r, err)
		return
	}
	tok, u, err := s.Identity.Login(r.Context(), in.Email, in.Password, in.Code, r.UserAgent(), ip, s.Cfg.SessionTTL)
	if err == nil {
		err = s.Identity.SignInSucceeded(r.Context(), account, ip)
	}
	if err != nil {
		if errors.Is(err, identity.ErrInvalidCredentials) || errors.Is(err, identity.ErrWrongCode) {
			if ferr := s.Identity.SignInFailed(r.Context(), account, ip); ferr != nil {
				httpx.Fail(w, r, ferr) // without the count there is no protection against guessing
				return
			}
			logx.From(r.Context()).Warn("login failed", "email_domain", domainOf(in.Email))
			if errors.Is(err, identity.ErrWrongCode) {
				httpx.Fail(w, r, mapErr(err))
				return
			}
			httpx.Fail(w, r, httpx.Errorf(401, "invalid_credentials", "invalid email or password"))
			return
		}
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var orgs []tenancy.Org
	_ = s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		orgs, err = tenancy.OrgsForUser(r.Context(), tx, u.ID)
		for _, o := range orgs {
			_, _ = audit.Append(r.Context(), tx, o.ID, o.CellID, audit.Entry{Actor: "user:" + u.Email, ActorKind: "user", Action: "auth.login",
				Target: "user:" + u.ID, Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: map[string]any{"ip": httpx.ClientIP(r)}})
		}
		return err
	})
	httpx.JSON(w, 200, map[string]any{"token": tok, "expires_in": int(s.Cfg.SessionTTL.Seconds()), "user": u, "orgs": orgs})
}

// changePassword replaces the caller's own password and ends their other sessions.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "a password can only be changed from an interactive session"))
		return
	}
	in, ok := decodeInto[struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}](w, r)
	if !ok {
		return
	}
	var ended int64
	if s.accountAction(w, r, "auth.password_changed", func(tx pgx.Tx) (map[string]any, error) {
		var err error
		ended, err = s.Identity.ChangePassword(r.Context(), tx, p.UserID, p.SessionID, in.Current, in.New)
		return map[string]any{"sessions_ended": ended}, err
	}) {
		httpx.JSON(w, 200, map[string]any{"sessions_ended": ended})
	}
}

func domainOf(e string) string {
	if i := strings.LastIndex(e, "@"); i >= 0 {
		return e[i+1:]
	}
	return ""
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.SessionID != "" {
		if err := s.Identity.RevokeSession(r.Context(), p.SessionID); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	w.WriteHeader(204)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var orgs []tenancy.Org
	var extra []authority.Extra
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		if orgs, err = tenancy.OrgsForUser(r.Context(), tx, p.UserID); err != nil {
			return err
		}
		extra, err = extraOf(r.Context(), tx, p, "")
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	orgs = reachable(p, orgs)
	beyond := map[string]any{} // organizations where the person may do more than their role for a while
	perms := map[string][]string{}
	locked := []string{} // organizations that ask for a second factor this session does not have
	for _, o := range orgs {
		var xs []authority.Extra
		for _, x := range extra {
			if x.TenantID == o.ID {
				xs = append(xs, x)
			}
		}
		perms[o.ID] = authz.Permissions(o.Role, authority.Plain(xs))
		if len(xs) > 0 {
			beyond[o.ID] = extraJSON(xs)
		}
		if p.Kind == "user" && o.SecondFactorRequired && secondFactorMissing(p, o.ID) {
			locked = append(locked, o.Slug)
		}
	}
	httpx.JSON(w, 200, map[string]any{"user": map[string]any{"id": p.UserID, "email": p.Email, "display_name": p.DisplayName, "platform_admin": p.PlatformAdmin},
		"auth_kind": p.Kind, "sso_session": p.SSOTenantID != "", "second_factor": p.SecondFactor, "second_factor_missing": locked, "scopes": p.Scopes, "orgs": orgs, "permissions": perms, "extra": beyond})
}

// reachable keeps the organizations a credential may act in.
func reachable(p *identity.Principal, orgs []tenancy.Org) []tenancy.Org {
	out := []tenancy.Org{}
	for _, o := range orgs {
		if p.InOrg(o.ID) {
			out = append(out, o)
		}
	}
	return out
}

func (s *Server) catalog(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, 200, map[string]any{"stats": s.Catalog.Stats(), "domains": s.Catalog.Domains})
}

func (s *Server) catalogMaturity(w http.ResponseWriter, r *http.Request) {
	domains, total := s.Catalog.Maturity()
	httpx.JSON(w, 200, map[string]any{"domains": domains, "total": total, "method": "planned 0, prototype 1, beta 2, ga 3; score is the share of all-ga; deprecated and not-applicable capabilities are left out"})
}

func (s *Server) providerScorecards(w http.ResponseWriter, r *http.Request) {
	known := s.Catalog.IDs()
	out := []providers.Scorecard{}
	for _, c := range s.Registry.All() {
		out = append(out, providers.Score(c, known))
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, 200, map[string]any{"items": s.Registry.All()})
}

// ---- organizations ----

func (s *Server) listOrgs(w http.ResponseWriter, r *http.Request) {
	s.me(w, r)
}

func (s *Server) createOrg(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "organizations can only be created from an interactive session"))
		return
	}
	if p.SSOTenantID != "" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "you are signed in through one organization's identity provider, which is good for that organization only; sign in with a password to create another"))
		return
	}
	var in struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !tenancy.ValidSlug(in.Slug) || strings.TrimSpace(in.Name) == "" || len(in.Name) > 120 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "slug (a-z0-9-, 2-63) and name (1-120 chars) are required"))
		return
	}
	var org *tenancy.Org
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		if org, err = tenancy.CreateOrg(r.Context(), tx, in.Slug, in.Name, s.Cfg.CellID, p.UserID); err != nil {
			return err
		}
		_, err = audit.Append(r.Context(), tx, org.ID, org.CellID, audit.Entry{Actor: p.Actor(), ActorKind: p.Kind, Action: "org.create",
			Target: "org:" + org.ID, Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: map[string]any{"slug": in.Slug}})
		return err
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, org)
}

func (s *Server) getOrg(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	httpx.JSON(w, 200, map[string]any{"org": t.Org, "role": t.Role, "permissions": authz.Permissions(t.Role, authority.Plain(t.extra)), "extra": extraJSON(t.extra)})
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	out := map[string]any{}
	err := s.tx(r, t, func(tx pgx.Tx) error {
		counts, err := inventory.Counts(r.Context(), tx)
		if err != nil {
			return err
		}
		out["entity_types"] = counts
		var ents, rels, conns, pending, running, succeeded, failed, projects int
		q := func(sql string, dst *int) {
			if err == nil {
				err = tx.QueryRow(r.Context(), sql).Scan(dst)
			}
		}
		q(`SELECT count(*) FROM entities WHERE lifecycle_state<>'missing'`, &ents)
		q(`SELECT count(*) FROM relationships WHERE valid_to IS NULL`, &rels)
		q(`SELECT count(*) FROM connections`, &conns)
		q(`SELECT count(*) FROM change_requests WHERE status='awaiting_approval'`, &pending)
		q(`SELECT count(*) FROM change_requests WHERE status IN ('planning','approved','executing','executed','verifying')`, &running)
		q(`SELECT count(*) FROM change_requests WHERE status='succeeded'`, &succeeded)
		q(`SELECT count(*) FROM change_requests WHERE status IN ('failed','verification_failed','inconclusive','policy_denied','partially_applied')`, &failed)
		q(`SELECT count(*) FROM projects`, &projects)
		if err != nil {
			return err
		}
		out["totals"] = map[string]int{"entities": ents, "relationships": rels, "connections": conns, "projects": projects,
			"changes_awaiting_approval": pending, "changes_in_flight": running, "changes_succeeded": succeeded, "changes_unsuccessful": failed}
		methods := []map[string]any{} // never null: a new organization has none
		rows, err := tx.Query(r.Context(), `SELECT discovery_method, count(*), avg(confidence) FROM relationships WHERE valid_to IS NULL GROUP BY 1 ORDER BY 2 DESC`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var m string
			var n int
			var c float64
			if err := rows.Scan(&m, &n, &c); err != nil {
				rows.Close()
				return err
			}
			methods = append(methods, map[string]any{"method": m, "count": n, "avg_confidence": c})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		out["relationship_methods"] = methods
		var oldest, newest *time.Time
		_ = tx.QueryRow(r.Context(), `SELECT min(last_discovery_at), max(last_discovery_at) FROM connections`).Scan(&oldest, &newest)
		out["freshness"] = map[string]any{"oldest_discovery": oldest, "newest_discovery": newest}
		recent, err := s.Changes.List(r.Context(), tx, "", "", 6)
		out["recent_changes"] = recent
		if err != nil {
			return err
		}
		au, err := audit.List(r.Context(), tx, t.Org.ID, 0, 8, "")
		out["recent_audit"] = au
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, out)
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	var m []tenancy.Member
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		m, err = tenancy.ListMembers(r.Context(), tx, t.Org.ID)
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": m, "roles": authz.RoleNames()})
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	var in struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password,omitempty"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !authz.ValidRole(in.Role) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "unknown role"))
		return
	}
	if in.Role == "owner" && t.Role != "owner" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only owners can grant the owner role"))
		return
	}
	var userID string
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		u, err := s.Identity.FindUserByEmail(r.Context(), tx, in.Email)
		if err != nil {
			if in.Password == "" {
				return &change.ErrInvalid{Msg: "user does not exist; provide display_name and an initial password (min 12 chars) to create a local account"}
			}
			if in.DisplayName == "" {
				in.DisplayName = in.Email
			}
			if u, err = s.Identity.CreateUser(r.Context(), tx, in.Email, in.DisplayName, in.Password, false); err != nil {
				return &change.ErrInvalid{Msg: err.Error()}
			}
		}
		userID = u.ID
		if in.Role != "owner" {
			var current string
			if err := tx.QueryRow(r.Context(), `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, t.Org.ID, u.ID).Scan(&current); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if current == "owner" {
				if t.Role != "owner" {
					return &change.ErrForbidden{Msg: "only owners can change an owner's role"}
				}
				if n, _ := tenancy.CountOwners(r.Context(), tx, t.Org.ID); n <= 1 {
					return &change.ErrConflict{Msg: "cannot demote the last owner"}
				}
			}
		}
		if err := tenancy.UpsertMember(r.Context(), tx, t.Org.ID, t.Org.CellID, u.ID, in.Role); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "member.upsert", "user:"+u.ID, map[string]any{"email": u.Email, "role": in.Role})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"user_id": userID, "role": in.Role})
}

// ---- projects ----

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ProjectRead)
	if t == nil {
		return
	}
	var ps []tenancy.Project
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; ps, err = tenancy.ListProjects(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(ps)})
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ProjectWrite)
	if t == nil {
		return
	}
	var in struct {
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Description string `json:"description"`
		OwnerRef    string `json:"owner_ref"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.OwnerRef == "" {
		in.OwnerRef = t.actor()
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Description) > 2000 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "name required; description max 2000 chars"))
		return
	}
	var p *tenancy.Project
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if p, err = tenancy.CreateProject(r.Context(), tx, t.Org.ID, t.Org.CellID, in.Slug, in.Name, in.Description, in.OwnerRef); err != nil {
			if !tenancy.ValidSlug(in.Slug) {
				return &change.ErrInvalid{Msg: err.Error()}
			}
			return err
		}
		return s.auditTx(r, tx, t, "project.create", "project:"+p.ID, map[string]any{"slug": in.Slug})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, p)
}

// ---- API tokens ----

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.TokenManage)
	if t == nil {
		return
	}
	var toks []identity.APIToken
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		toks, err = s.Identity.ListAPITokens(r.Context(), tx, t.P.UserID)
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(toks)})
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.TokenManage)
	if t == nil {
		return
	}
	if t.P.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "API tokens cannot mint other tokens"))
		return
	}
	var in struct {
		Name    string   `json:"name"`
		Scopes  []string `json:"scopes"`
		TTLDays int      `json:"ttl_days"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	maxTTL := s.settings(r, t).MaxTokenTTLDays
	if in.TTLDays <= 0 {
		in.TTLDays = min(30, maxTTL)
	}
	if in.Name == "" || len(in.Name) > 80 || !authz.ValidScopes(in.Scopes) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "name (1-80) and valid scopes required"))
		return
	}
	if in.TTLDays > maxTTL {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "ttl_days exceeds the organisation maximum of %d", maxTTL))
		return
	}
	var plain string
	var tok *identity.APIToken
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		plain, tok, err = s.Identity.CreateAPIToken(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, in.Name, in.Scopes, time.Duration(in.TTLDays)*24*time.Hour)
		if err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "token.create", "token:"+tok.ID, map[string]any{"name": in.Name, "scopes": in.Scopes, "ttl_days": in.TTLDays})
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 201, map[string]any{"token": plain, "meta": tok, "note": "store this token now; it is not shown again"})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.TokenManage)
	if t == nil {
		return
	}
	err := s.tx(r, t, func(tx pgx.Tx) error {
		if err := s.Identity.RevokeAPIToken(r.Context(), tx, t.P.UserID, r.PathValue("id")); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "token.revoke", "token:"+r.PathValue("id"), nil)
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

// ---- secrets & connections ----

func (s *Server) putSecret(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionWrite)
	if t == nil {
		return
	}
	var in struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.Value == "" || len(in.Value) > 8192 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "value required (max 8KiB)"))
		return
	}
	var ref string
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if ref, err = s.Secrets.Put(r.Context(), tx, t.Org.ID, t.Org.CellID, in.Name, in.Value); err != nil {
			if quota.IsExceeded(err) || errors.Is(err, secrets.ErrKeyUnavailable) {
				return err
			}
			return &change.ErrInvalid{Msg: err.Error()}
		}
		return s.auditTx(r, tx, t, "secret.put", "secret:"+in.Name, nil) // never the value
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"ref": ref})
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionRead)
	if t == nil {
		return
	}
	var cs []discovery.Connection
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; cs, err = s.Discovery.List(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(cs)})
}

// checkConnection is what every new or tested connection must pass before a worker sees it.
func (s *Server) checkConnection(r *http.Request, t *tenantCtx, name string, config map[string]any, ref string) error {
	p, ok := s.Registry.Get(name)
	if !ok {
		return httpx.Errorf(400, "invalid", "unknown provider %q", name)
	}
	if st := s.settings(r, t); !st.ProviderAllowed(name) {
		return httpx.Errorf(403, "provider_not_allowed", "provider %q is not allowed by organisation settings", name)
	}
	if err := p.ValidateConfig(config); err != nil {
		return httpx.Errorf(400, "invalid_config", "%v", err)
	}
	for k := range config {
		if lk := strings.ToLower(k); strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
			return httpx.Errorf(400, "invalid_config", "config must not contain credentials (%s); use secret_ref", k)
		}
	}
	if !secrets.ValidRef(ref) {
		return httpx.Errorf(400, "invalid", "secret_ref must be local:<name>, env:AETHER_SECRET_<NAME> or vault:<path>")
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error { return secrets.CheckRef(r.Context(), tx, t.Org.ID, ref) }); err != nil {
		return mapErr(err)
	}
	return nil
}

// testConnection lets a worker try a connection that is not saved yet, or an edit of one that is.
func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionWrite)
	if t == nil {
		return
	}
	var in struct {
		ConnectionID string          `json:"connection_id"`
		Provider     string          `json:"provider"`
		Config       *map[string]any `json:"config"`
		SecretRef    *string         `json:"secret_ref"`
		Site         string          `json:"site"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	c := &discovery.Connection{ID: ids.New(), Provider: in.Provider, Config: map[string]any{}}
	if in.ConnectionID != "" {
		if err := s.tx(r, t, func(tx pgx.Tx) error {
			var err error
			c, err = s.Discovery.Get(r.Context(), tx, in.ConnectionID)
			return err
		}); err != nil {
			httpx.Fail(w, r, mapErr(err))
			return
		}
	} else if in.Site != "" {
		if !discovery.SiteRe.MatchString(in.Site) {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "site must be 1-63 lowercase letters, digits or '-'"))
			return
		}
		c.Site = &in.Site
	}
	if in.Config != nil && *in.Config != nil {
		c.Config = *in.Config
	}
	if in.SecretRef != nil {
		c.SecretRef = *in.SecretRef
	}
	if err := s.checkConnection(r, t, c.Provider, c.Config, c.SecretRef); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var run string
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if run, err = s.Discovery.Test(r.Context(), tx, t.Org.ID, t.Org.CellID, c, t.actor(), logx.RequestID(r.Context())); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "connection.test", "connection:"+c.ID, map[string]any{"provider": c.Provider, "config": c.Config, "has_secret": c.SecretRef != "", "saved": in.ConnectionID != ""})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"run_id": run})
}

func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionWrite)
	if t == nil {
		return
	}
	var in struct {
		Name           string         `json:"name"`
		Provider       string         `json:"provider"`
		Config         map[string]any `json:"config"`
		SecretRef      string         `json:"secret_ref"`
		ManagementMode string         `json:"management_mode"`
		Tier           string         `json:"tier"`
		ProjectID      string         `json:"project_id"`
		Discover       bool           `json:"discover"`
		Site           string         `json:"site"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.Config == nil {
		in.Config = map[string]any{}
	}
	if err := s.checkConnection(r, t, in.Provider, in.Config, in.SecretRef); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	switch in.ManagementMode {
	case "", "managed", "observed", "external", "imported", "retired":
	default:
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid management_mode"))
		return
	}
	switch in.Tier {
	case "", "unspecified", "production", "non_production":
	default:
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "tier must be unspecified, production or non_production"))
		return
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 80 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "name required (max 80)"))
		return
	}
	c := &discovery.Connection{Name: in.Name, Provider: in.Provider, Config: in.Config, SecretRef: in.SecretRef, ManagementMode: in.ManagementMode, Tier: in.Tier}
	if in.Site != "" {
		if !discovery.SiteRe.MatchString(in.Site) {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "site must be 1-63 lowercase letters, digits or '-'"))
			return
		}
		c.Site = &in.Site
	}
	if in.ProjectID != "" {
		if !ids.Valid(in.ProjectID) {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid project_id"))
			return
		}
		c.ProjectID = &in.ProjectID
	}
	var runID string
	err := s.tx(r, t, func(tx pgx.Tx) error {
		if err := s.Discovery.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, c, t.actor()); err != nil {
			return err
		}
		if err := s.auditTx(r, tx, t, "connection.create", "connection:"+c.ID, map[string]any{"provider": c.Provider, "name": c.Name, "config": c.Config, "tier": c.Tier, "has_secret": c.SecretRef != ""}); err != nil {
			return err
		}
		if in.Discover {
			var err error
			runID, err = s.Discovery.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, c, t.actor(), logx.RequestID(r.Context()))
			return err
		}
		return nil
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	c.HasSecret = c.SecretRef != ""
	httpx.JSON(w, 201, map[string]any{"connection": c, "discovery_run_id": runID})
}

func (s *Server) getConnection(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionRead)
	if t == nil {
		return
	}
	var c *discovery.Connection
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		c, err = s.Discovery.Get(r.Context(), tx, r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	caps, _ := s.Registry.Describe(c.Provider)
	httpx.JSON(w, 200, map[string]any{"connection": c, "provider": caps})
}

func (s *Server) discover(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.DiscoveryRun)
	if t == nil {
		return
	}
	var runID string
	err := s.tx(r, t, func(tx pgx.Tx) error {
		c, err := s.Discovery.Get(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		if runID, err = s.Discovery.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, c, t.actor(), logx.RequestID(r.Context())); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "discovery.start", "connection:"+c.ID, map[string]any{"run_id": runID})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"run_id": runID})
}

// ---- inventory & NEXUS ----

func (s *Server) listEntities(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	q := r.URL.Query()
	f := inventory.Filter{Type: q.Get("type"), Query: q.Get("q"), ConnectionID: q.Get("connection_id"), Lifecycle: q.Get("lifecycle"),
		Limit: httpx.QueryInt(r, "limit", 50, 1, 500), Offset: httpx.QueryInt(r, "offset", 0, 0, 1_000_000)}
	if f.ConnectionID != "" && !ids.Valid(f.ConnectionID) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid connection_id"))
		return
	}
	var items []inventory.Entity
	var total int
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		items, total, err = inventory.List(r.Context(), tx, f)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(items), "total": total, "limit": f.Limit, "offset": f.Offset})
}

func (s *Server) entityID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !ids.Valid(id) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return "", false
	}
	return id, true
}

func (s *Server) getEntity(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var e *inventory.Entity
	var edges []inventory.Edge
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if e, err = inventory.Get(r.Context(), tx, id); err != nil {
			return err
		}
		edges, err = inventory.Edges(r.Context(), tx, id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"entity": e, "edges": orEmpty(edges)})
}

func (s *Server) entityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var h []inventory.HistoryEntry
	err := s.tx(r, t, func(tx pgx.Tx) error {
		if _, err := inventory.Get(r.Context(), tx, id); err != nil {
			return err
		}
		var err error
		h, err = inventory.History(r.Context(), tx, id)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(h)})
}

func (s *Server) entityImpact(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var imp *nexus.Impact
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		imp, err = nexus.BlastRadius(r.Context(), tx, id, httpx.QueryInt(r, "depth", 6, 1, 10))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, imp)
}

func (s *Server) graph(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	var asOf *time.Time
	if v := r.URL.Query().Get("as_of"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "as_of must be RFC 3339"))
			return
		}
		asOf = &ts
	}
	var g *inventory.Graph
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		g, err = inventory.Snapshot(r.Context(), tx, asOf, r.URL.Query().Get("type"), httpx.QueryInt(r, "limit", 400, 1, 3000))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	switch f := r.URL.Query().Get("format"); f {
	case "", "json":
		httpx.JSON(w, 200, g)
	case "dot", "svg", "png":
		title := "AETHERION resource graph: " + t.Org.Slug
		if asOf != nil {
			title += " as of " + asOf.UTC().Format(time.RFC3339)
		}
		dot := g.DOT(title)
		ctype, body := "text/vnd.graphviz; charset=utf-8", dot
		if f != "dot" {
			out, err := inventory.Render(r.Context(), dot, f)
			if errors.Is(err, inventory.ErrNoRenderer) {
				httpx.Fail(w, r, httpx.Errorf(501, "renderer_unavailable", "%s", err.Error()))
				return
			} else if err != nil {
				httpx.Fail(w, r, httpx.Errorf(500, "render_failed", "%s", err.Error()))
				return
			}
			ctype, body = map[string]string{"svg": "image/svg+xml", "png": "image/png"}[f], out
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="graph-%s.%s"`, t.Org.Slug, f))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(body)
	default:
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "format must be json, dot, svg or png"))
	}
}

// ---- changes ----

// beforeID reads ?before=<id>: a list goes on with what is older than that entry.
func beforeID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.URL.Query().Get("before")
	if id != "" && !ids.Valid(id) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "before must be the id of a listed entry"))
		return "", false
	}
	return id, true
}

func (s *Server) listChanges(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var cs []change.Change
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		cs, err = s.Changes.List(r.Context(), tx, r.URL.Query().Get("status"), before, httpx.QueryInt(r, "limit", 50, 1, 200))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": cs})
}

func (s *Server) createChange(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeCreate)
	if t == nil {
		return
	}
	var in change.Request
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !ids.Valid(in.ConnectionID) || (in.ProjectID != "" && !ids.Valid(in.ProjectID)) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "valid connection_id required"))
		return
	}
	in.IdempotencyKey = r.Header.Get("Idempotency-Key")
	if len(in.IdempotencyKey) > 128 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "Idempotency-Key too long"))
		return
	}
	if in.ProjectID == "" && s.settings(r, t).RequireProjectForChanges {
		httpx.Fail(w, r, httpx.Errorf(400, "project_required", "this organisation requires every change to name a project"))
		return
	}
	var c *change.Change
	var created bool
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if in.ProjectID != "" {
			if err := tenancy.CanUseProject(r.Context(), tx, in.ProjectID, t.P.UserID, t.Role); err != nil {
				return err
			}
		}
		c, created, err = s.Changes.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in, logx.RequestID(r.Context()))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	status := 201
	if !created {
		status = 200
	}
	httpx.JSON(w, status, c)
}

func (s *Server) getChange(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var c *change.Change
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; c, err = s.Changes.Get(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, c)
}

func (s *Server) getUndo(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Changes.Undo(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) undoChange(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeOptional[struct {
		EvenIfChanged bool `json:"even_if_changed"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ChangeCreate, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Changes.Get(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		if c.ProjectID != nil {
			if err := tenancy.CanUseProject(r.Context(), tx, *c.ProjectID, t.P.UserID, t.Role); err != nil {
				return nil, err
			}
		}
		return s.Changes.RequestUndo(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), c.ID, in.EvenIfChanged, logx.RequestID(r.Context()))
	})
}

func (s *Server) decide(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t := s.org(w, withStandIns(r), authz.ChangeApprove)
		if t == nil {
			return
		}
		id, ok := s.entityID(w, r)
		if !ok {
			return
		}
		var in struct {
			Comment string `json:"comment"`
		}
		if r.ContentLength != 0 {
			if err := httpx.Decode(r, &in); err != nil {
				httpx.Fail(w, r, err)
				return
			}
		}
		if len(in.Comment) > 2000 {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "comment too long"))
			return
		}
		var c *change.Change
		var denied error
		err := s.tx(r, t, func(tx pgx.Tx) error {
			var err error
			c, err = s.Changes.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.approver(), kind, in.Comment, logx.RequestID(r.Context()))
			var f *change.ErrForbidden
			if err != nil && asForbidden(err, &f) {
				denied = err
				return nil // commit the denial audit entry
			}
			return err
		})
		if denied != nil {
			err = denied
		}
		if err != nil {
			httpx.Fail(w, r, mapErr(err))
			return
		}
		httpx.JSON(w, 200, c)
	}
}

func (s *Server) cancelChange(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeCancel)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	var c *change.Change
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		c, err = s.Changes.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), in.Reason, logx.RequestID(r.Context()))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, c)
}

// ---- workflows, audit, evidence, policy ----

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkflowRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var runs []workflow.Run
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		runs, err = s.Engine.ListRuns(r.Context(), tx, before, httpx.QueryInt(r, "limit", 50, 1, 200))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(runs)})
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkflowRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var run *workflow.Run
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; run, err = s.Engine.GetRun(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	for i := range run.Jobs {
		run.Jobs[i].Input = redactInput(run.Jobs[i].Input)
	}
	httpx.JSON(w, 200, run)
}

// redactInput strips secret references from job inputs shown to users.
func redactInput(b json.RawMessage) json.RawMessage {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	if c, ok := m["connection"].(map[string]any); ok {
		if _, has := c["secret_ref"]; has {
			c["secret_ref"] = "[reference hidden]"
		}
	}
	out, _ := json.Marshal(m)
	return out
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.AuditRead)
	if t == nil {
		return
	}
	var recs []audit.Record
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		recs, err = audit.List(r.Context(), tx, t.Org.ID, int64(httpx.QueryInt(r, "before", 0, 0, 1<<31-1)), httpx.QueryInt(r, "limit", 50, 1, 500), r.URL.Query().Get("action"))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(recs)})
}

func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.AuditRead)
	if t == nil {
		return
	}
	var res *audit.VerifyResult
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; res, err = audit.Verify(r.Context(), tx, t.Org.ID); return err }); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, res)
}

func (s *Server) listEvidence(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EvidenceRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var recs []evidence.Record
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		recs, err = s.Evidence.List(r.Context(), tx, before, httpx.QueryInt(r, "limit", 50, 1, 200))
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(recs)})
}

func (s *Server) loadEvidence(w http.ResponseWriter, r *http.Request) (*tenantCtx, *evidence.Record, []byte, bool) {
	t := s.org(w, r, authz.EvidenceRead)
	if t == nil {
		return nil, nil, nil, false
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return nil, nil, nil, false
	}
	var rec *evidence.Record
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; rec, err = s.Evidence.Get(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return nil, nil, nil, false
	}
	data, err := s.Evidence.Store.Get(r.Context(), t.Org.ID, rec.BlobSHA256)
	if err != nil {
		httpx.Fail(w, r, fmt.Errorf("evidence blob: %w", err))
		return nil, nil, nil, false
	}
	return t, rec, data, true
}

func (s *Server) getEvidence(w http.ResponseWriter, r *http.Request) {
	_, rec, data, ok := s.loadEvidence(w, r)
	if !ok {
		return
	}
	var b evidence.Bundle
	_ = json.Unmarshal(data, &b)
	bad := evidence.VerifyBundle(&b)
	httpx.JSON(w, 200, map[string]any{"record": rec, "bundle": b, "integrity": map[string]any{"blob_sha256_verified": true, "items_failed": orEmpty(bad), "valid": len(bad) == 0}})
}

func (s *Server) downloadEvidence(w http.ResponseWriter, r *http.Request) {
	t, rec, data, ok := s.loadEvidence(w, r)
	if !ok {
		return
	}
	_ = s.tx(r, t, func(tx pgx.Tx) error {
		return s.auditTx(r, tx, t, "evidence.export", "evidence:"+rec.ID, map[string]any{"sha256": rec.BlobSHA256})
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="evidence-%s.json"`, rec.ID))
	w.Header().Set("X-Content-SHA256", rec.BlobSHA256)
	_, _ = w.Write(data)
}

func (s *Server) simulatePolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[authz.ChangeInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicySimulate, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"input": in, "decision": s.Changes.EvaluatePolicy(r.Context(), tx, t.Org.ID, in), "simulated": true}, nil
	})
}

// eventStream streams live tenant events as Server-Sent Events.
func (s *Server) eventStream(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		if u, ok2 := w.(interface{ Unwrap() http.ResponseWriter }); ok2 {
			fl, ok = u.Unwrap().(http.Flusher)
		}
	}
	if !ok {
		httpx.Fail(w, r, httpx.Errorf(500, "streaming_unsupported", "streaming unsupported"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, stop := s.Dispatcher.Listen(t.Org.ID)
	defer stop()
	fmt.Fprintf(w, ": connected\n\n")
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprintf(w, ": ping\n\n")
			fl.Flush()
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, b)
			fl.Flush()
		}
	}
}

// listCertificates reports discovered TLS certificates by expiry (CAP-INF-013).
func (s *Server) listCertificates(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	days := httpx.QueryInt(r, "within_days", 30, 1, 3650)
	var rep *inventory.CertificateReport
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		rep, err = inventory.Certificates(r.Context(), tx, days, r.URL.Query().Get("attention") == "true", time.Now().UTC())
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, rep)
}
