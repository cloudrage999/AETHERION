package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/metrics"
	"github.com/aetherion/aetherion/internal/relauthz"
)

// Relationship-based authorization with OpenFGA (CAP-SEC-005).

func (s *Server) getRelAuthz(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		st, err := s.RelAuthz.Get(r.Context(), tx, t.Org.ID)
		if st == nil && err == nil {
			return map[string]any{"configured": false}, nil
		}
		return st, err
	})
}

func (s *Server) putRelAuthz(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[relauthz.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.RelAuthz.Put(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) listRelGrants(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		g, err := s.RelAuthz.Grants(r.Context(), tx, t.Org.ID, r.URL.Query().Get("object"))
		return map[string]any{"grants": g}, err
	})
}

func (s *Server) addRelGrant(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[relauthz.Grant](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MembersManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.RelAuthz.AddGrant(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) removeRelGrant(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"removed": true}, s.RelAuthz.RemoveGrant(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) checkRelation(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.opsTx(w, r, authz.MembersManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		ok, err := s.RelAuthz.Check(r.Context(), tx, t.Org.ID, q.Get("user_id"), q.Get("relation"), q.Get("object"))
		return map[string]any{"allowed": ok}, err
	})
}

// orgRel authorizes perm on one object: the member's role decides, and when the organization
// has relationship authorization configured, the relation on object can grant the operation
// (grant mode) or is also required below admin (restrict mode). API tokens keep their scopes:
// a relationship never widens a token beyond them.
func (s *Server) orgRel(w http.ResponseWriter, r *http.Request, perm, relation, object string) *tenantCtx {
	t := s.member(w, r)
	if t == nil {
		return nil
	}
	d := authz.Check(authz.Subject{Role: t.Role, Scopes: t.scopes()}, perm)
	if s.RelAuthz == nil || (t.P.Kind == "api_token" && !authz.ScopeAllows(t.scopes(), perm)) {
		if !d.Allowed {
			s.deny(w, r, t, perm, d.Reason, 403)
			return nil
		}
		return t
	}
	admin := authz.Check(authz.Subject{Role: t.Role}, authz.OrgAdmin).Allowed
	var rd relauthz.Decision
	err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		rd, err = s.RelAuthz.Decide(r.Context(), tx, t.Org.ID, t.P.UserID, d.Allowed, admin, relation, object)
		return err
	})
	if err != nil {
		s.deny(w, r, t, perm, "authorization could not be evaluated", 503)
		return nil
	}
	metrics.AuthzDecisions.WithLabelValues(perm, map[bool]string{true: "allow", false: "deny"}[rd.Allowed]).Inc()
	if !rd.Allowed {
		code := 403
		if rd.Unavailable && d.Allowed {
			code = 503
		}
		s.deny(w, r, t, perm, rd.Reason, code)
		return nil
	}
	return t
}
