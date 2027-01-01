package api

import (
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/celldir"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Global management plane: the directory of managed and customer-controlled cells
// (CAP-DPL-007, CAP-DPL-008). Cells report outbound with their own token; this plane never
// connects into a cell. Registration and retirement are for platform administrators.

func dirErr(err error) error {
	if e, ok := err.(*celldir.Error); ok {
		return httpx.Errorf(e.Code, "directory", "%s", e.Msg)
	}
	return err
}

func (s *Server) listDirectoryCells(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		cells, err := celldir.List(r.Context(), tx)
		return map[string]any{"cells": cells, "stale_after_seconds": int(celldir.StaleAfter.Seconds())}, dirErr(err)
	})
}

func (s *Server) registerDirectoryCell(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[celldir.CellInput](w, r)
	if !ok {
		return
	}
	s.system(w, r, 201, func(tx pgx.Tx) (any, error) {
		c, tok, err := celldir.Register(r.Context(), tx, principal(r).Actor(), in)
		if err != nil {
			return nil, dirErr(err)
		}
		if err := celldir.Event(r.Context(), tx, c.ID, "directory.cell_registered", principal(r).Actor(), map[string]any{"kind": c.Kind, "region": c.Region}); err != nil {
			return nil, err
		}
		return map[string]any{"cell": c, "report_token": tok,
			"note": "The report token is shown once. Give it to the cell as AETHER_DIRECTORY_TOKEN_FILE."}, nil
	})
}

// rotateDirectoryToken replaces a cell's report token, for example after a copy of it got out.
func (s *Server) rotateDirectoryToken(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		tok, err := celldir.RotateToken(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, dirErr(err)
		}
		if err := celldir.Event(r.Context(), tx, r.PathValue("id"), "directory.token_rotated", principal(r).Actor(), nil); err != nil {
			return nil, err
		}
		return map[string]any{"report_token": tok, "note": "The report token is shown once, and the old one no longer works. Give it to the cell as AETHER_DIRECTORY_TOKEN_FILE."}, nil
	})
}

func (s *Server) retireDirectoryCell(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		c, err := celldir.Retire(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, dirErr(err)
		}
		return c, celldir.Event(r.Context(), tx, c.ID, "directory.cell_retired", principal(r).Actor(), nil)
	})
}

func (s *Server) directoryCell(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		c, err := celldir.Get(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, dirErr(err)
		}
		ev, err := celldir.Events(r.Context(), tx, c.ID)
		return map[string]any{"cell": c, "events": ev}, err
	})
}

// directoryReport is called by cells, with the cell's report token instead of a user session.
func (s *Server) directoryReport(w http.ResponseWriter, r *http.Request) {
	tok, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found || !strings.HasPrefix(tok, "aethcell_") {
		httpx.Fail(w, r, httpx.Errorf(401, "unauthorized", "a cell report token is required"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	in, ok := decodeInto[celldir.Report](w, r)
	if !ok {
		return
	}
	var out map[string]any
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		out, err = celldir.Accept(r.Context(), tx, tok, in)
		return err
	}); err != nil {
		httpx.Fail(w, r, dirErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}

// directoryRoute tells a browser which cell serves an organization. It is public, like the
// sign-in page that uses it, and answers the same 404 for unknown and retired organizations.
func (s *Server) directoryRoute(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		out, err = celldir.Route(r.Context(), tx, r.PathValue("org"))
		return err
	}); err != nil {
		httpx.Fail(w, r, dirErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}
