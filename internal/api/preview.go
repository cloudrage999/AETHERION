package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/preview"
)

// Ephemeral preview environments for pull and merge requests (CAP-DEV-012).

func (s *Server) getPreviewSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Previews.GetSettings(r.Context(), tx, r.PathValue("id"))
	})
}

// putPreviewSettings needs permission to create environments: previews install on its behalf.
func (s *Server) putPreviewSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[preview.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.EnvironmentWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if !t.can(authz.DeliveryWrite) {
			return nil, httpx.ErrForbidden
		}
		return s.Previews.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("id"), in)
	})
}

func (s *Server) listPreviews(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Previews.List(r.Context(), tx, r.PathValue("id"), r.URL.Query().Get("number"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

// previewHook applies a verified pull/merge request event.
func (s *Server) previewHook(w http.ResponseWriter, r *http.Request, tenant, cell, pipelineID string, parse func([]byte) (*preview.Event, error), body []byte) {
	ev, err := parse(body)
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "bad_request", "%s", err.Error()))
		return
	}
	if ev == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var out *preview.Outcome
	if err := s.DB.InTenant(r.Context(), tenant, func(tx pgx.Tx) error {
		var e error
		out, e = s.Previews.Handle(r.Context(), tx, tenant, cell, pipelineID, *ev, logx.RequestID(r.Context()))
		return e
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, http.StatusAccepted, out)
}
