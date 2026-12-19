package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// Tenant placement registry and moves between cells (CAP-TEN-016). Platform administrators only.

func (s *Server) system(w http.ResponseWriter, r *http.Request, status int, fn func(tx pgx.Tx) (any, error)) {
	if !s.platformAdmin(w, r) {
		return
	}
	var out any
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		out, err = fn(tx)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, status, out)
}

// orgAudit appends an audit entry to the organization named in the route.
func orgAudit(r *http.Request, tx pgx.Tx, slug, action string, payload map[string]any) error {
	var id, cell string
	if err := tx.QueryRow(r.Context(), `SELECT id::text, cell_id FROM organizations WHERE slug=$1`, slug).Scan(&id, &cell); err != nil {
		return &tenancy.Error{Code: 404, Msg: "organization not found"}
	}
	_, err := audit.Append(r.Context(), tx, id, cell, audit.Entry{Actor: principal(r).Actor(), ActorKind: "user", Action: action, Target: "org:" + slug,
		Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: payload})
	return err
}

func (s *Server) listCells(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		cs, err := tenancy.Cells(r.Context(), tx, s.Cfg.CellID)
		return map[string]any{"items": cs, "this_cell": s.Cfg.CellID}, err
	})
}

func (s *Server) putCell(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[tenancy.CellInput](w, r)
	if !ok {
		return
	}
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		if err := tenancy.PutCell(r.Context(), tx, r.PathValue("id"), in); err != nil {
			return nil, err
		}
		return tenancy.GetCell(r.Context(), tx, r.PathValue("id"), s.Cfg.CellID)
	})
}

func (s *Server) getPlacement(w http.ResponseWriter, r *http.Request) {
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		return tenancy.GetPlacement(r.Context(), tx, r.PathValue("org"))
	})
}

func (s *Server) putResidency(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Residency []string `json:"residency"`
	}](w, r)
	if !ok {
		return
	}
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		p, err := tenancy.GetPlacement(r.Context(), tx, r.PathValue("org"))
		if err != nil {
			return nil, err
		}
		c, err := tenancy.GetCell(r.Context(), tx, p.CellID, s.Cfg.CellID)
		if err != nil {
			return nil, err
		}
		for _, t := range in.Residency {
			found := false
			for _, have := range c.Residency {
				found = found || have == t
			}
			if !found {
				return nil, &tenancy.Error{Code: 409, Msg: "the organization's current cell " + c.ID + " does not satisfy " + t + "; move it first"}
			}
		}
		if err := tenancy.SetResidency(r.Context(), tx, r.PathValue("org"), in.Residency); err != nil {
			return nil, err
		}
		if err := orgAudit(r, tx, r.PathValue("org"), "org.residency_set", map[string]any{"residency": in.Residency}); err != nil {
			return nil, err
		}
		return tenancy.GetPlacement(r.Context(), tx, r.PathValue("org"))
	})
}

func (s *Server) planMove(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		To string `json:"to"`
	}](w, r)
	if !ok {
		return
	}
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		return tenancy.PlanMove(r.Context(), tx, r.PathValue("org"), in.To, s.Cfg.CellID)
	})
}

func (s *Server) moveOrg(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		To     string `json:"to"`
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.system(w, r, 200, func(tx pgx.Tx) (any, error) {
		mp, err := tenancy.Move(r.Context(), tx, r.PathValue("org"), in.To, s.Cfg.CellID, principal(r).Actor(), in.Reason)
		if err != nil {
			return nil, err
		}
		if err := orgAudit(r, tx, r.PathValue("org"), "org.cell_moved", map[string]any{"from": mp.FromCell, "to": mp.ToCell, "rows": mp.TotalRows, "reason": in.Reason}); err != nil {
			return nil, err
		}
		return mp, nil
	})
}
