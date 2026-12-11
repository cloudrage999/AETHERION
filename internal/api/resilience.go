package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Resilience lab (CAP-NEX-028): saved what-if scenarios that are re-run as the graph changes.

func (s *Server) listScenarios(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	run(s, w, r, t, 200, func(tx pgx.Tx) (map[string]any, error) {
		out, err := nexus.Scenarios(r.Context(), tx)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createScenario(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryWrite)
	if t == nil {
		return
	}
	in, ok := decodeInto[struct {
		Name        string              `json:"name"`
		Description string              `json:"description"`
		Request     nexus.WhatIfRequest `json:"request"`
	}](w, r)
	if !ok {
		return
	}
	run(s, w, r, t, 201, func(tx pgx.Tx) (map[string]any, error) {
		sc, err := nexus.SaveScenario(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Name, in.Description, in.Request)
		return map[string]any{"scenario": sc}, err
	})
}

func (s *Server) runScenario(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	run(s, w, r, t, 201, func(tx pgx.Tx) (map[string]any, error) {
		rn, err := nexus.RunScenario(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id)
		return map[string]any{"run": rn}, err
	})
}

func (s *Server) deleteScenario(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryWrite)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error { return nexus.DeleteScenario(r.Context(), tx, id) }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}
