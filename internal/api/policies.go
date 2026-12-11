package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/policy"
)

// ---- organization change policies in Rego (CAP-SEC-003) ----

func (s *Server) listChangePolicies(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.PolicySimulate, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Policies.List(r.Context(), tx)
		return map[string]any{"items": out, "package": policy.Package}, err
	})
}

func (s *Server) createChangePolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[policy.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicyManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Policies.Put(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), "", in)
	})
}

func (s *Server) getChangePolicy(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.PolicySimulate, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Policies.Get(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) updateChangePolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[policy.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicyManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Policies.Put(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
	})
}

func (s *Server) deleteChangePolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeOptional[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicyManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"deleted": true}, s.Policies.Delete(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
	})
}

// checkChangePolicy compiles a module and runs its tests without saving it.
func (s *Server) checkChangePolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[policy.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicySimulate, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Policies.Check(r.Context(), in)
	})
}
