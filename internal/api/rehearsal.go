package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// startRehearsal rehearses an upgrade on a throwaway copy of the environment (CAP-NEX-012).
func (s *Server) startRehearsal(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	if d := authz.Check(t.subject(), authz.ChangeCreate); !d.Allowed {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "%s", d.Reason))
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in environment.RehearsalRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var out *environment.Rehearsal
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.StartRehearsal(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, out)
}

func (s *Server) listRehearsals(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var out []environment.Rehearsal
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.Rehearsals(r.Context(), tx, id, before)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) getRehearsal(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	var out *environment.Rehearsal
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.Rehearsal(r.Context(), tx, r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}
