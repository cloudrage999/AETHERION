package api

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/hybrid"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// listFleet is the hybrid fleet view: every discovered virtual machine on private and public
// compute connections, with normalized power state (CAP-INF-005).
func (s *Server) listFleet(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.InventoryRead)
	if t == nil {
		return
	}
	q := r.URL.Query()
	sel := hybrid.Selector{Cloud: q.Get("cloud"), Provider: q.Get("provider"), Region: q.Get("region"), Power: q.Get("power"), NamePrefix: q.Get("name_prefix")}
	var f *hybrid.Fleet
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		f, err = hybrid.List(r.Context(), tx, sel)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, f)
}

// fleetAction turns start, stop or snapshot over selected machines into one change per machine
// on that machine's connection. dry_run returns the changes without creating them.
func (s *Server) fleetAction(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ChangeCreate)
	if t == nil {
		return
	}
	var in hybrid.ActionInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	for _, id := range in.Selector.EntityIDs {
		if !ids.Valid(id) {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid entity id"))
			return
		}
	}
	if in.ProjectID != "" && !ids.Valid(in.ProjectID) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "invalid project_id"))
		return
	}
	if in.ProjectID == "" && s.settings(r, t).RequireProjectForChanges && !in.DryRun {
		httpx.Fail(w, r, httpx.Errorf(400, "project_required", "this organisation requires every change to name a project"))
		return
	}
	var outs []hybrid.Outcome
	err := s.tx(r, t, func(tx pgx.Tx) error {
		if in.ProjectID != "" {
			if err := tenancy.CanUseProject(r.Context(), tx, in.ProjectID, t.P.UserID, t.Role); err != nil {
				return err
			}
		}
		var reqs []hybrid.Outcome
		o, creqs, err := hybrid.Plan(r.Context(), tx, in)
		if err != nil {
			return err
		}
		reqs = o
		if in.DryRun {
			outs = reqs
			return nil
		}
		i := 0
		for k := range reqs {
			if reqs[k].Status != "would_create" {
				continue
			}
			c, _, err := s.Changes.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), creqs[i], logx.RequestID(r.Context()))
			i++
			if err != nil {
				return err
			}
			reqs[k].ChangeID, reqs[k].Status = c.ID, "change_created"
		}
		outs = reqs
		return nil
	})
	var inv *hybrid.ErrInvalid
	if errors.As(err, &inv) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "%s", inv.Msg))
		return
	}
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	created := 0
	for _, o := range outs {
		if o.Status == "change_created" {
			created++
		}
	}
	status := 201
	if in.DryRun || created == 0 {
		status = 200
	}
	httpx.JSON(w, status, map[string]any{"action": in.Action, "dry_run": in.DryRun, "changes_created": created, "machines": outs})
}
