package api

import (
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/selfservice"
)

// Developer self-service actions (CAP-DEV-013).

func (t *tenantCtx) caller() selfservice.Caller {
	return selfservice.Caller{Actor: t.actor(), UserID: t.P.UserID, Role: t.Role}
}

// seesAllRuns: organization admins and approvers see every run; others their own.
func (t *tenantCtx) seesAllRuns() bool {
	return t.can(authz.OrgAdmin) || slices.Contains([]string{"owner", "admin", "approver"}, t.Role)
}

func (s *Server) listSelfServiceActions(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SelfService.List(r.Context(), tx, t.Role, t.can(authz.OrgAdmin))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) putSelfServiceAction(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[selfservice.ActionInput](w, r)
	if !ok {
		return
	}
	in.Name = r.PathValue("name")
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.SelfService.Put(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"action": a}, err
	})
}

func (s *Server) getSelfServiceAction(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.SelfService.Get(r.Context(), tx, r.PathValue("name"))
		if err == nil && !t.can(authz.OrgAdmin) && (!a.Enabled || !slices.Contains(a.AllowedRoles, t.Role)) {
			return nil, &selfservice.Error{Code: 404, Msg: "action not found"}
		}
		return map[string]any{"action": a}, err
	})
}

func (s *Server) runSelfServiceAction(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Inputs map[string]any `json:"inputs"`
		Note   string         `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalRead, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.SelfService.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.caller(), r.PathValue("name"), in.Inputs, in.Note, logx.RequestID(r.Context()))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) listSelfServiceRuns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SelfService.Runs(r.Context(), tx, t.caller(), t.seesAllRuns(), r.URL.Query().Get("status"), before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) getSelfServiceRun(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.SelfService.GetRun(r.Context(), tx, r.PathValue("id"))
		if err == nil && run.Requester != t.actor() && !t.seesAllRuns() {
			return nil, &selfservice.Error{Code: 404, Msg: "run not found"}
		}
		return map[string]any{"run": run}, err
	})
}

func (s *Server) decideSelfServiceRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Approve bool   `json:"approve"`
		Note    string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.SelfService.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.caller(), r.PathValue("id"), in.Approve, in.Note, logx.RequestID(r.Context()))
		return map[string]any{"run": run}, err
	})
}
