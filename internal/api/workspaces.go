package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/workspace"
)

// Developer workspaces (CAP-DEV-002..007, CAP-DEV-010). Developers manage their own;
// organization admins set the policy and can stop or delete anyone's, but only an owner can
// obtain a workspace's access token.

func (s *Server) getWorkspaceSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		st, err := s.Workspaces.GetSettings(r.Context(), tx)
		return map[string]any{"settings": st}, err
	})
}

func (s *Server) putWorkspaceSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[workspace.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		st, err := s.Workspaces.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"settings": st}, err
	})
}

func (s *Server) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		owner := t.actor()
		if r.URL.Query().Get("all") == "true" {
			if !t.can(authz.OrgAdmin) {
				return nil, httpx.ErrForbidden
			}
			owner = ""
		}
		out, err := s.Workspaces.List(r.Context(), tx, owner)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[workspace.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		ws, err := s.Workspaces.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in, logx.RequestID(r.Context()))
		return map[string]any{"workspace": ws}, err
	})
}

func (s *Server) getWorkspace(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		ws, err := s.Workspaces.Get(r.Context(), tx, id)
		if err == nil && ws.Owner != t.actor() && !t.can(authz.OrgAdmin) {
			return nil, httpx.ErrNotFound
		}
		return map[string]any{"workspace": ws}, err
	})
}

func (s *Server) workspaceAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.entityID(w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.DevPortalWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			ws, err := s.Workspaces.Act(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, action, t.can(authz.OrgAdmin), logx.RequestID(r.Context()))
			return map[string]any{"workspace": ws}, err
		})
	}
}

func (s *Server) extendWorkspace(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Hours int `json:"hours"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		ws, err := s.Workspaces.Extend(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in.Hours, t.can(authz.OrgAdmin))
		return map[string]any{"workspace": ws}, err
	})
}

func (s *Server) workspaceAccess(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.opsTx(w, r, authz.DevPortalWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Workspaces.Access(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id)
		return map[string]any{"access": a}, err
	})
}

func (s *Server) snapshotWorkspace(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Name string `json:"name"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sn, err := s.Workspaces.TakeSnapshot(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in.Name, logx.RequestID(r.Context()))
		return map[string]any{"snapshot": sn}, err
	})
}

func (s *Server) deleteWorkspaceSnapshot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"status": "deleting"}, s.Workspaces.DropSnapshot(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, logx.RequestID(r.Context()))
	})
}

func (s *Server) sweepWorkspaces(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	n, err := s.Workspaces.Sweep(r.Context(), t.Org.ID)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"queued": n})
}
