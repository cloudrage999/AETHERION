package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/federation"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// Identity federation API: OIDC single sign-on (CAP-TEN-008) and SCIM 2.0 (CAP-TEN-011).

func (s *Server) getSSO(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Federation.GetConfig(r.Context(), tx)
		return map[string]any{"sso": c, "callback_url": s.oidcCallbackURL(r)}, err
	})
}

// ownerSetsIdentity keeps the choice of identity provider with the owners: whoever chooses it can
// have it say they are anyone in the organization, an owner included.
func ownerSetsIdentity(t *tenantCtx) error {
	if t.Role != "owner" {
		return httpx.Errorf(403, "forbidden", "only an owner can change how people sign in to this organization")
	}
	return nil
}

func (s *Server) putSSO(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[federation.Config](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := ownerSetsIdentity(t); err != nil {
			return nil, err
		}
		c, err := s.Federation.PutConfig(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"sso": c, "callback_url": s.oidcCallbackURL(r)}, err
	})
}

func (s *Server) listScimTokens(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Federation.ScimTokens(r.Context(), tx)
		return map[string]any{"items": orEmpty(out), "scim_base_url": s.publicBase(r) + "/scim/v2/" + t.Org.Slug}, err
	})
}

func (s *Server) createScimToken(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Name string `json:"name"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		tok, rec, err := s.Federation.CreateScimToken(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Name)
		return map[string]any{"token": tok, "scim_token": rec, "scim_base_url": s.publicBase(r) + "/scim/v2/" + t.Org.Slug}, err
	})
}

func (s *Server) revokeScimToken(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"revoked": true}, s.Federation.RevokeScimToken(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

// publicBase is the externally visible origin: AETHER_PUBLIC_URL when set, else the request's.
func (s *Server) publicBase(r *http.Request) string {
	if s.Cfg.PublicURL != "" {
		return strings.TrimRight(s.Cfg.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) oidcCallbackURL(r *http.Request) string {
	return s.publicBase(r) + "/api/v1/auth/oidc/callback"
}

const ssoCookie = "aether_sso"

// ssoBrowser marks the browser that starts a sign-in, so that only it can finish. The mark is no
// credential. An existing one is kept: two tabs may be signing in at the same time.
func (s *Server) ssoBrowser(w http.ResponseWriter, r *http.Request) string {
	v := ""
	if c, err := r.Cookie(ssoCookie); err == nil && len(c.Value) >= 32 && len(c.Value) <= 128 {
		v = c.Value
	}
	if v == "" {
		v = ids.Token("")
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: v, Path: "/api/v1/auth", MaxAge: 900, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.publicBase(r), "https:")})
	return v
}

// oidcStart sends the browser to the organization's identity provider.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	u, err := s.Federation.Start(r.Context(), r.PathValue("org"), s.oidcCallbackURL(r), r.URL.Query().Get("redirect"), s.ssoBrowser(w, r))
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	http.Redirect(w, r, u, http.StatusFound)
}

// oidcCallback completes sign-in and sends the browser back to the console with a one-time
// code (never a session token in the URL).
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		http.Redirect(w, r, "/login?sso_error="+url.QueryEscape("the identity provider returned "+e), http.StatusFound)
		return
	}
	res, err := s.Federation.Callback(r.Context(), q.Get("state"), q.Get("code"), s.oidcCallbackURL(r))
	if err != nil {
		var fe *federation.Error
		msg := "sign-in failed"
		if errors.As(err, &fe) {
			msg = fe.Msg
		} else {
			logx.From(r.Context()).Error("oidc callback failed", "err", err)
		}
		http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(msg), http.StatusFound)
		return
	}
	sep := "?"
	if strings.Contains(res.Redirect, "?") {
		sep = "&"
	}
	http.Redirect(w, r, res.Redirect+sep+"sso_code="+url.QueryEscape(res.Code), http.StatusFound)
}

func (s *Server) oidcExchange(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	browser := ""
	if c, err := r.Cookie(ssoCookie); err == nil {
		browser = c.Value
	}
	tok, u, err := s.Federation.Exchange(r.Context(), in.Code, browser, r.UserAgent(), httpx.ClientIP(r))
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var orgs []tenancy.Org
	p, err := s.Identity.Resolve(r.Context(), tok)
	if err == nil {
		err = s.DB.System(r.Context(), func(tx pgx.Tx) error {
			var err error
			orgs, err = tenancy.OrgsForUser(r.Context(), tx, u.ID)
			orgs = reachable(p, orgs)
			return err
		})
	}
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"token": tok, "expires_in": int(s.Cfg.SessionTTL.Seconds()), "user": u, "orgs": orgs})
}

// ---- SCIM 2.0 ----

func scimJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func scimFail(w http.ResponseWriter, r *http.Request, err error) {
	var se *federation.ScimError
	if !errors.As(err, &se) {
		logx.From(r.Context()).Error("scim request failed", "err", err)
		se = &federation.ScimError{Status: 500, Detail: "internal error"}
	}
	scimJSON(w, se.Status, map[string]any{"schemas": []string{federation.SchemaError}, "status": strconv.Itoa(se.Status), "scimType": se.ScimType, "detail": se.Detail})
}

// scim authenticates the organization's SCIM token and runs fn in its tenant.
func (s *Server) scim(fn func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, cell, err := s.Federation.ScimTenant(r.Context(), r.PathValue("org"), bearer(r))
		if err != nil {
			scimFail(w, r, err)
			return
		}
		base := s.publicBase(r) + "/scim/v2/" + r.PathValue("org")
		var status int
		var out any
		if err := s.DB.InTenant(r.Context(), tenant, func(tx pgx.Tx) error {
			var err error
			status, out, err = fn(w, r, tenant, cell, base, tx)
			return err
		}); err != nil {
			scimFail(w, r, err)
			return
		}
		switch v := out.(type) {
		case *federation.ScimUser:
			v.Meta.Location = base + "/Users/" + v.ID
		case *federation.ScimGroup:
			v.Meta.Location = base + "/Groups/" + v.ID
		}
		scimJSON(w, status, out)
	}
}

func scimBody[T any](r *http.Request) (T, error) {
	var v T
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(&v); err != nil {
		return v, &federation.ScimError{Status: 400, ScimType: "invalidSyntax", Detail: "request body is not valid JSON"}
	}
	return v, nil
}

func qInt(r *http.Request, k string, def int) int {
	if n, err := strconv.Atoi(r.URL.Query().Get(k)); err == nil {
		return n
	}
	return def
}

func (s *Server) scimRoutes(mux *http.ServeMux) {
	p := "/scim/v2/{org}"
	mux.HandleFunc("GET "+p+"/ServiceProviderConfig", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		return 200, federation.ServiceProviderConfig(base), nil
	}))
	mux.HandleFunc("GET "+p+"/ResourceTypes", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		return 200, federation.ResourceTypes(base), nil
	}))
	mux.HandleFunc("GET "+p+"/Users", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		out, err := s.Federation.ListScimUsers(r.Context(), tx, r.URL.Query().Get("filter"), qInt(r, "startIndex", 1), qInt(r, "count", 100))
		return 200, out, err
	}))
	mux.HandleFunc("POST "+p+"/Users", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		in, err := scimBody[federation.ScimUser](r)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.Federation.CreateScimUser(r.Context(), tx, tenant, cell, in)
		return 201, out, err
	}))
	mux.HandleFunc("GET "+p+"/Users/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		out, err := s.Federation.GetScimUser(r.Context(), tx, r.PathValue("id"))
		return 200, out, err
	}))
	mux.HandleFunc("PUT "+p+"/Users/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		in, err := scimBody[federation.ScimUser](r)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.Federation.ReplaceScimUser(r.Context(), tx, tenant, cell, r.PathValue("id"), in)
		return 200, out, err
	}))
	mux.HandleFunc("PATCH "+p+"/Users/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		in, err := scimBody[federation.PatchRequest](r)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.Federation.PatchScimUser(r.Context(), tx, tenant, cell, r.PathValue("id"), in)
		return 200, out, err
	}))
	mux.HandleFunc("DELETE "+p+"/Users/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		return 204, nil, s.Federation.DeleteScimUser(r.Context(), tx, tenant, cell, r.PathValue("id"))
	}))
	members := func(r *http.Request) bool {
		return !strings.Contains(r.URL.Query().Get("excludedAttributes"), "members")
	}
	mux.HandleFunc("GET "+p+"/Groups", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		out, err := s.Federation.ListScimGroups(r.Context(), tx, r.URL.Query().Get("filter"), qInt(r, "startIndex", 1), qInt(r, "count", 100), members(r))
		return 200, out, err
	}))
	mux.HandleFunc("POST "+p+"/Groups", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		in, err := scimBody[federation.ScimGroup](r)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.Federation.CreateScimGroup(r.Context(), tx, tenant, cell, in)
		return 201, out, err
	}))
	mux.HandleFunc("GET "+p+"/Groups/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		out, err := s.Federation.GetScimGroup(r.Context(), tx, r.PathValue("id"), members(r))
		return 200, out, err
	}))
	mux.HandleFunc("PUT "+p+"/Groups/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		in, err := scimBody[federation.ScimGroup](r)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.Federation.ReplaceScimGroup(r.Context(), tx, tenant, cell, r.PathValue("id"), in)
		return 200, out, err
	}))
	mux.HandleFunc("PATCH "+p+"/Groups/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		in, err := scimBody[federation.PatchRequest](r)
		if err != nil {
			return 0, nil, err
		}
		out, err := s.Federation.PatchScimGroup(r.Context(), tx, tenant, cell, r.PathValue("id"), in)
		return 200, out, err
	}))
	mux.HandleFunc("DELETE "+p+"/Groups/{id}", s.scim(func(w http.ResponseWriter, r *http.Request, tenant, cell, base string, tx pgx.Tx) (int, any, error) {
		return 204, nil, s.Federation.DeleteScimGroup(r.Context(), tx, tenant, cell, r.PathValue("id"))
	}))
}

// ---- LDAP directories (CAP-TEN-010, CAP-INT-004) ----

func (s *Server) getLDAP(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Federation.GetLDAPConfig(r.Context(), tx)
		return map[string]any{"ldap": c, "login_url": "/api/v1/auth/ldap/" + t.Org.Slug + "/login"}, err
	})
}

func (s *Server) putLDAP(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[federation.LDAPConfig](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := ownerSetsIdentity(t); err != nil {
			return nil, err
		}
		c, err := s.Federation.PutLDAPConfig(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"ldap": c, "login_url": "/api/v1/auth/ldap/" + t.Org.Slug + "/login"}, err
	})
}

// testLDAP looks a login up with the service account and shows its groups and mapped role.
func (s *Server) testLDAP(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Login string `json:"login"`
	}](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	du, err := s.Federation.TestLDAP(r.Context(), t.Org.ID, in.Login)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"user": du})
}

// ldapLogin signs in with directory credentials.
func (s *Server) ldapLogin(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}](w, r)
	if !ok {
		return
	}
	tok, u, err := s.Federation.LDAPLogin(r.Context(), r.PathValue("org"), in.Username, in.Password, in.Code, r.UserAgent(), httpx.ClientIP(r))
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"token": tok, "expires_in": int(s.Cfg.SessionTTL.Seconds()), "user": u})
}

// migrateDirectory plans or applies access for everyone in the organization's LDAP directory
// (CAP-MIG-028).
func (s *Server) migrateDirectory(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		DryRun          *bool `json:"dry_run"`
		RemoveUnmatched bool  `json:"remove_unmatched"`
	}](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	dry := in.DryRun == nil || *in.DryRun
	email := ""
	if t.P.Kind == "user" {
		email = strings.TrimPrefix(t.actor(), "user:")
	}
	out, err := s.Federation.MigrateDirectory(r.Context(), t.Org.ID, t.Org.CellID, t.actor(), email, dry, in.RemoveUnmatched)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}
