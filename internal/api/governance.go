package api

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/reconcile"
)

func (s *Server) getGovernance(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*inventory.Governance, error) {
		return inventory.GetGovernance(r.Context(), tx, id)
	})
}

func (s *Server) governEntity(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryWrite)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in inventory.Patch
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*inventory.Governance, error) {
		return inventory.Govern(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in, logx.RequestID(r.Context()))
	})
}

func (s *Server) listEntityTypes(w http.ResponseWriter, r *http.Request) {
	if t := s.org(w, r, authz.InventoryRead); t == nil {
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": inventory.Types()})
}

func (s *Server) listDrift(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := reconcile.Proposals(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) remediateEntity(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeCreate)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in struct {
		Environment string `json:"environment"`
	}
	if r.ContentLength > 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	svc := reconcile.Service{Changes: s.Changes}
	run(s, w, r, t, 201, func(tx pgx.Tx) (map[string]any, error) {
		c, p, err := svc.Remediate(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in.Environment, logx.RequestID(r.Context()))
		if err != nil {
			return nil, err
		}
		return map[string]any{"change": c, "proposal": p}, nil
	})
}

func (s *Server) graphHealth(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*nexus.Health, error) {
		return nexus.GraphHealth(r.Context(), tx, time.Now())
	})
}

// whatIf runs a read-only scenario over the live graph (CAP-NEX-014).
func (s *Server) whatIf(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	req, ok := decodeInto[nexus.WhatIfRequest](w, r)
	if !ok {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*nexus.WhatIfResult, error) {
		return nexus.WhatIf(r.Context(), tx, req)
	})
}

func (s *Server) listRetention(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := inventory.RetentionPolicies(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) putRetention(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryWrite)
	if t == nil {
		return
	}
	var in inventory.RetentionPolicy
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (*inventory.RetentionPolicy, error) {
		return inventory.SetRetention(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, logx.RequestID(r.Context()))
	})
}

func (s *Server) applyRetention(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryWrite)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		pruned, err := inventory.ApplyRetention(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), logx.RequestID(r.Context()))
		return map[string]any{"pruned": pruned}, err
	})
}
