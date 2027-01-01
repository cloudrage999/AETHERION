package api

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/access"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/notify"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// pathID validates a uuid path value.
func pathID(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	v := r.PathValue(name)
	if !ids.Valid(v) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return "", false
	}
	return v, true
}

// settings loads the organisation settings in its own tenant transaction.
func (s *Server) settings(r *http.Request, t *tenantCtx) tenancy.Settings {
	st := tenancy.DefaultSettings()
	_ = s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		st, err = tenancy.GetSettings(r.Context(), tx)
		return err
	})
	return st
}

// ---- organisation settings (CAP-ADM-001) ----

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	var st tenancy.Settings
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; st, err = tenancy.GetSettings(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"settings": st, "org": t.Org})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	// A client that does not know the second-factor setting must not turn it off by leaving it out.
	var in tenancy.Settings
	var wasRequired bool
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		wasRequired, err = tenancy.SecondFactorRequired(r.Context(), tx, t.Org.ID)
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	in.RequireSecondFactor = wasRequired
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.RequireSecondFactor && !wasRequired && secondFactorMissing(t.P, t.Org.ID) {
		httpx.Fail(w, r, httpx.Errorf(400, "second_factor_missing", "set up your own second factor first, so that this does not lock you out"))
		return
	}
	known := []string{}
	for _, c := range s.Registry.All() {
		known = append(known, c.Name)
	}
	var st tenancy.Settings
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if st, err = tenancy.SaveSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, known); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "org.settings_update", "org:"+t.Org.ID, map[string]any{"settings": st})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"settings": st})
}

func (s *Server) updateOrg(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		if err := tenancy.RenameOrg(r.Context(), tx, t.Org.ID, in.Name); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "org.rename", "org:"+t.Org.ID, map[string]any{"from": t.Org.Name, "to": in.Name})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	t.Org.Name = in.Name
	httpx.JSON(w, 200, t.Org)
}

// ---- members (CAP-ADM-002) ----

func (s *Server) updateMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !authz.ValidRole(in.Role) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "unknown role"))
		return
	}
	var prev string
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var cur string
		_ = tx.QueryRow(r.Context(), `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, t.Org.ID, uid).Scan(&cur)
		if (in.Role == "owner" || cur == "owner") && t.Role != "owner" {
			return &tenancy.Error{Code: 403, Msg: "only owners can grant or change the owner role"}
		}
		var err error
		if prev, err = tenancy.SetRole(r.Context(), tx, t.Org.ID, uid, in.Role); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "member.role_change", "user:"+uid, map[string]any{"from": prev, "to": in.Role})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"user_id": uid, "role": in.Role, "previous_role": prev})
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var cur string
		_ = tx.QueryRow(r.Context(), `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, t.Org.ID, uid).Scan(&cur)
		if cur == "owner" && t.Role != "owner" {
			return &tenancy.Error{Code: 403, Msg: "only owners can remove an owner"}
		}
		prev, err := tenancy.RemoveMember(r.Context(), tx, t.Org.ID, uid)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE api_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, uid); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "member.remove", "user:"+uid, map[string]any{"previous_role": prev})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

// memberRole returns the user's role in the organisation or not-found.
func (s *Server) memberRole(r *http.Request, t *tenantCtx, uid string) (string, error) {
	var role string
	err := s.tx(r, t, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, t.Org.ID, uid).Scan(&role)
	})
	return role, err
}

// revokeMemberSessions signs a member out everywhere (CAP-TEN-012).
func (s *Server) revokeMemberSessions(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = httpx.Decode(r, &in)
	role, err := s.memberRole(r, t, uid)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if role == "owner" && t.Role != "owner" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only owners can sign out an owner"))
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "revoked by administrator"
	}
	n, err := s.Identity.RevokeSessions(r.Context(), uid, "", "", t.actor(), reason)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	_ = s.tx(r, t, func(tx pgx.Tx) error {
		return s.auditTx(r, tx, t, "member.sessions_revoke", "user:"+uid, map[string]any{"revoked": n, "reason": reason})
	})
	httpx.JSON(w, 200, map[string]any{"revoked": n})
}

// ---- own sessions (CAP-TEN-012) ----

func (s *Server) mySessions(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "sessions are managed from an interactive session"))
		return
	}
	ss, err := s.Identity.Sessions(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(ss)})
}

func (s *Server) revokeMySession(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "sessions are managed from an interactive session"))
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.Identity.RevokeSessions(r.Context(), p.UserID, id, "", p.Actor(), "revoked by user"); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "sessions are managed from an interactive session"))
		return
	}
	n, err := s.Identity.RevokeSessions(r.Context(), p.UserID, "", p.SessionID, p.Actor(), "signed out other sessions")
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"revoked": n})
}

// ---- token exchange (CAP-TEN-017) ----

func (s *Server) delegateToken(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	var in struct {
		Purpose    string   `json:"purpose"`
		Scopes     []string `json:"scopes"`
		TTLSeconds int      `json:"ttl_seconds"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	in.Purpose = strings.TrimSpace(in.Purpose)
	if in.Purpose == "" || len(in.Purpose) > 120 || !authz.ValidScopes(in.Scopes) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "purpose (1-120) and valid scopes required"))
		return
	}
	if in.TTLSeconds == 0 {
		in.TTLSeconds = 900
	}
	// A session may delegate only what its role grants; a token only what it holds.
	if t.P.Kind == "user" && !authz.ScopesCover(authz.Roles[t.Role], in.Scopes) {
		httpx.Fail(w, r, httpx.Errorf(403, "delegation_refused", "requested scopes exceed your role"))
		return
	}
	var plain string
	var tok *identity.APIToken
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		plain, tok, err = s.Identity.Delegate(r.Context(), tx, t.P, t.Org.ID, t.Org.CellID, in.Purpose, in.Scopes,
			time.Duration(in.TTLSeconds)*time.Second, authz.ScopesCover)
		if err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "token.delegate", "token:"+tok.ID, map[string]any{"purpose": in.Purpose, "scopes": in.Scopes,
			"ttl_seconds": in.TTLSeconds, "parent_token_id": tok.ParentID})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"token": plain, "meta": tok, "note": "short-lived delegated token; store it only as long as the task needs it"})
}

// ---- service accounts (CAP-TEN-007) ----

func (s *Server) listServiceAccounts(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	var out []identity.ServiceAccount
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		out, err = s.Identity.ServiceAccounts(r.Context(), tx, t.Org.ID)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) createServiceAccount(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	if t.P.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "service accounts are created from an interactive session"))
		return
	}
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Role        string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.Role == "" {
		in.Role = "viewer"
	}
	if !authz.ValidRole(in.Role) || in.Role == "owner" {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "service accounts take a non-owner role"))
		return
	}
	if in.Role == "admin" && t.Role != "owner" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only owners can create admin service accounts"))
		return
	}
	if len(in.Description) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "description max 500 chars"))
		return
	}
	var a *identity.ServiceAccount
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		if a, err = s.Identity.CreateServiceAccount(r.Context(), tx, t.Org.ID, t.Org.Slug, in.Name, in.Description, t.P.UserID); err != nil {
			return err
		}
		if err := tenancy.UpsertMember(r.Context(), tx, t.Org.ID, t.Org.CellID, a.ID, in.Role); err != nil {
			return err
		}
		a.Role = in.Role
		return s.auditTx(r, tx, t, "service_account.create", "user:"+a.ID, map[string]any{"name": in.Name, "role": in.Role})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, a)
}

func (s *Server) serviceAccount(w http.ResponseWriter, r *http.Request, t *tenantCtx) (string, bool) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return "", false
	}
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error { return s.Identity.ServiceAccountOf(r.Context(), tx, t.Org.ID, id) }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return "", false
	}
	return id, true
}

func (s *Server) createServiceToken(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	if t.P.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "API tokens cannot mint other tokens"))
		return
	}
	id, ok := s.serviceAccount(w, r, t)
	if !ok {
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
	max := s.settings(r, t).MaxTokenTTLDays
	if in.TTLDays <= 0 {
		in.TTLDays = min(30, max)
	}
	if in.Name == "" || len(in.Name) > 80 || !authz.ValidScopes(in.Scopes) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "name (1-80) and valid scopes required"))
		return
	}
	if in.TTLDays > max {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "ttl_days exceeds the organisation maximum of %d", max))
		return
	}
	var disabled bool
	_ = s.DB.System(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT disabled FROM users WHERE id=$1`, id).Scan(&disabled)
	})
	if disabled {
		httpx.Fail(w, r, httpx.Errorf(409, "conflict", "service account is disabled"))
		return
	}
	var plain string
	var tok *identity.APIToken
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if plain, tok, err = s.Identity.CreateServiceToken(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.P.UserID, in.Name, in.Scopes,
			time.Duration(in.TTLDays)*24*time.Hour); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "service_account.token_create", "token:"+tok.ID, map[string]any{"account": id, "name": in.Name, "scopes": in.Scopes, "ttl_days": in.TTLDays})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"token": plain, "meta": tok, "note": "store this token now; it is not shown again"})
}

func (s *Server) revokeServiceToken(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	id, ok := s.serviceAccount(w, r, t)
	if !ok {
		return
	}
	tid, ok := pathID(w, r, "token_id")
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		if err := s.Identity.RevokeAPIToken(r.Context(), tx, id, tid); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "service_account.token_revoke", "token:"+tid, map[string]any{"account": id})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) disableServiceAccount(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.MembersManage)
	if t == nil {
		return
	}
	id, ok := s.serviceAccount(w, r, t)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = httpx.Decode(r, &in)
	if strings.TrimSpace(in.Reason) == "" {
		in.Reason = "disabled by administrator"
	}
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		if err := s.Identity.DisableUser(r.Context(), tx, id, t.actor(), in.Reason); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "service_account.disable", "user:"+id, map[string]any{"reason": in.Reason})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

// ---- projects and products (CAP-PRJ-001/004) ----

func (s *Server) getProject(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ProjectRead)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var p *tenancy.Project
	var ms []tenancy.ProjectMember
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if p, err = tenancy.GetProject(r.Context(), tx, id); err != nil {
			return err
		}
		ms, err = tenancy.ProjectMembers(r.Context(), tx, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"project": p, "members": orEmpty(ms), "roles": tenancy.ProjectRoles})
}

// projectLead reports whether the caller may administer the project: org project:write
// for open projects, and for members-only projects an org owner/admin or a project lead.
func (s *Server) projectLead(r *http.Request, tx pgx.Tx, t *tenantCtx, p *tenancy.Project) error {
	if p.Access == "open" || t.Role == "owner" || t.Role == "admin" {
		return nil
	}
	var role string
	_ = tx.QueryRow(r.Context(), `SELECT role FROM project_members WHERE project_id=$1 AND user_id=$2`, p.ID, t.P.UserID).Scan(&role)
	if role == "lead" {
		return nil
	}
	return &tenancy.Error{Code: 403, Msg: "only a project lead or an organisation admin can change this project"}
}

func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ProjectWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in tenancy.ProjectPatch
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var p *tenancy.Project
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		cur, err := tenancy.GetProject(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := s.projectLead(r, tx, t, cur); err != nil {
			return err
		}
		if p, err = tenancy.UpdateProject(r.Context(), tx, id, in); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "project.update", "project:"+id, map[string]any{"patch": in})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, p)
}

func (s *Server) putProjectMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ProjectWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !slices.Contains(tenancy.ProjectRoles, in.Role) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "role must be lead, contributor or viewer"))
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		p, err := tenancy.GetProject(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := s.projectLead(r, tx, t, p); err != nil {
			return err
		}
		if err := tenancy.SetProjectMember(r.Context(), tx, t.Org.ID, t.Org.CellID, id, uid, in.Role, t.actor()); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "project.member_set", "project:"+id, map[string]any{"user_id": uid, "role": in.Role})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"project_id": id, "user_id": uid, "role": in.Role})
}

func (s *Server) deleteProjectMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ProjectWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		p, err := tenancy.GetProject(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if err := s.projectLead(r, tx, t, p); err != nil {
			return err
		}
		if err := tenancy.RemoveProjectMember(r.Context(), tx, id, uid); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "project.member_remove", "project:"+id, map[string]any{"user_id": uid})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

// ---- notifications and activity (CAP-ADM-003) ----

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var items []notify.Notification
	var unread int
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		items, unread, err = notify.Inbox(r.Context(), tx, t.P.UserID, r.URL.Query().Get("unread") == "1", before, httpx.QueryInt(r, "limit", 50, 1, 200))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(items), "unread": unread})
}

func (s *Server) readNotification(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	id := ""
	if r.PathValue("id") != "" {
		var ok bool
		if id, ok = pathID(w, r, "id"); !ok {
			return
		}
	}
	var n int
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		n, err = notify.MarkRead(r.Context(), tx, t.P.UserID, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"marked": n})
}

func (s *Server) activityFeed(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	var items []notify.Activity
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		items, err = notify.Feed(r.Context(), tx, int64(httpx.QueryInt(r, "before", 0, 0, 1<<62)), httpx.QueryInt(r, "limit", 50, 1, 200))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(items)})
}

// ---- access reviews (CAP-SEC-012) ----

func (s *Server) listAccessReviews(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var out []access.Review
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Access.List(r.Context(), tx, before); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) startAccessReview(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	var in struct {
		Name    string `json:"name"`
		DueDays int    `json:"due_days"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var due *time.Time
	if in.DueDays > 0 {
		d := time.Now().UTC().Add(time.Duration(in.DueDays) * 24 * time.Hour)
		due = &d
	}
	var rv *access.Review
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		rv, err = s.Access.StartReview(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Name, due, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, rv)
}

func (s *Server) getAccessReview(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var rv *access.Review
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; rv, err = s.Access.Get(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, rv)
}

func (s *Server) decideAccessItem(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	item, ok := pathID(w, r, "item_id")
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var it *access.Item
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		it, err = s.Access.Decide(r.Context(), tx, id, item, t.P.UserID, t.actor(), in.Decision, in.Note)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, it)
}

func (s *Server) completeAccessReview(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var rv *access.Review
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		rv, err = s.Access.Complete(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, rv)
}

// ---- offboarding (CAP-SEC-030) ----

func (s *Server) offboardMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	uid, ok := pathID(w, r, "user_id")
	if !ok {
		return
	}
	var in struct {
		TransferTo string `json:"transfer_to"`
		Reason     string `json:"reason"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if !ids.Valid(in.TransferTo) || strings.TrimSpace(in.Reason) == "" {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "transfer_to (a member's user id) and reason are required"))
		return
	}
	role, err := s.memberRole(r, t, uid)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if role == "owner" && t.Role != "owner" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only owners can offboard an owner"))
		return
	}
	var res *access.OffboardResult
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		res, err = s.Access.Offboard(r.Context(), tx, t.Org.ID, t.Org.CellID, uid, in.TransferTo, t.actor(), in.Reason, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	// Sessions are global; sign the person out only when they belong to no other organisation.
	var others int
	_ = s.DB.System(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT count(*) FROM memberships WHERE user_id=$1`, uid).Scan(&others)
	})
	if others == 0 {
		if _, err := s.Identity.RevokeSessions(r.Context(), uid, "", "", t.actor(), "offboarded"); err == nil {
			res.SessionsRevoked = true
		}
	}
	httpx.JSON(w, 200, res)
}

// ---- connection administration (CAP-CMD-003) ----

func (s *Server) updateConnection(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in discovery.Patch
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.ProjectID != nil && *in.ProjectID != "" && !ids.Valid(*in.ProjectID) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid project_id"))
		return
	}
	var c *discovery.Connection
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if c, err = s.Discovery.Update(r.Context(), tx, id, in); err != nil {
			return err
		}
		if in.SecretRef != nil {
			in.SecretRef = new("changed") // the audit log is read by more people than may see references
		}
		return s.auditTx(r, tx, t, "connection.update", "connection:"+id, map[string]any{"patch": in})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"connection": c})
}

func (s *Server) retireConnection(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ConnectionWrite)
	if t == nil {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var c *discovery.Connection
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if c, err = s.Discovery.Retire(r.Context(), tx, id, t.actor(), in.Reason); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "connection.retire", "connection:"+id, map[string]any{"reason": in.Reason})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"connection": c})
}
