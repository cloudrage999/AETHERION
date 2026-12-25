package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/resource"
)

// run executes fn in the tenant transaction and writes its result.
func run[T any](s *Server, w http.ResponseWriter, r *http.Request, t *tenantCtx, code int, fn func(tx pgx.Tx) (T, error)) {
	var out T
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = fn(tx)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, code, out)
}

func (s *Server) listResources(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceRead)
	if t == nil {
		return
	}
	all := r.URL.Query().Get("include_retired") == "true"
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := s.Resources.List(r.Context(), tx, all)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) onboardResource(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceWrite)
	if t == nil {
		return
	}
	var in resource.OnboardRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	run(s, w, r, t, 201, func(tx pgx.Tx) (*resource.Resource, error) {
		return s.Resources.Onboard(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in, logx.RequestID(r.Context()))
	})
}

func (s *Server) getResource(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*resource.Resource, error) { return s.Resources.Get(r.Context(), tx, id) })
}

func (s *Server) retireResource(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceWrite)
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
	run(s, w, r, t, 200, func(tx pgx.Tx) (*resource.Resource, error) {
		return s.Resources.Retire(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in.Reason, logx.RequestID(r.Context()))
	})
}

func (s *Server) requestAllocation(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceRequest)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in resource.AllocationRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	run(s, w, r, t, 201, func(tx pgx.Tx) (*resource.Allocation, error) {
		return s.Resources.RequestAllocation(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in, logx.RequestID(r.Context()))
	})
}

func (s *Server) listAllocations(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceRead)
	if t == nil {
		return
	}
	st := r.URL.Query().Get("status")
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := s.Resources.Allocations(r.Context(), tx, st)
		if out == nil {
			out = []resource.Allocation{}
		}
		return map[string]any{"items": out}, err
	})
}

func (s *Server) decideAllocation(w http.ResponseWriter, r *http.Request, approve bool) {
	t := s.org(w, r, authz.ResourceApprove)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in struct {
		Note string `json:"note"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*resource.Allocation, error) {
		return s.Resources.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, approve, in.Note, logx.RequestID(r.Context()))
	})
}

func (s *Server) approveAllocation(w http.ResponseWriter, r *http.Request) {
	s.decideAllocation(w, r, true)
}
func (s *Server) rejectAllocation(w http.ResponseWriter, r *http.Request) {
	s.decideAllocation(w, r, false)
}

func (s *Server) reclaimAllocation(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ResourceWrite)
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
	run(s, w, r, t, 200, func(tx pgx.Tx) (*resource.Allocation, error) {
		return s.Resources.Reclaim(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in.Reason, logx.RequestID(r.Context()))
	})
}

// ---- investor and resource-provider workspace (CAP-UXW-003) ----

func (s *Server) providerWorkspace(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ResourceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Resources.ProviderWorkspace(r.Context(), tx, r.URL.Query().Get("party"))
	})
}

func (s *Server) listCommitments(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ResourceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		cs, err := s.Resources.Commitments(r.Context(), tx, "")
		return map[string]any{"items": cs}, err
	})
}

func (s *Server) addCommitment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[resource.CommitmentInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ResourceWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Resources.AddCommitment(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}
