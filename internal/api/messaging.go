package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Topic and queue explorer (CAP-DAT-009/010). Overviews need data:read; peeks read message
// payloads and need data:query, for the request and for its result.

func (s *Server) msgOverview(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataRead, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Data.Browse(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, nil, logx.RequestID(r.Context()))
		return map[string]any{"request": x}, err
	})
}

func (s *Server) msgPeek(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	in, ok := decodeInto[provider.PeekRequest](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataQuery, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Data.Browse(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, &in, logx.RequestID(r.Context()))
		return map[string]any{"request": x}, err
	})
}

func (s *Server) getMsgRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !ids.Valid(id) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.Data.MsgRequest(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		if x.Kind == "peek" && !t.can(authz.DataQuery) {
			return nil, httpx.ErrForbidden
		}
		return map[string]any{"request": x}, nil
	})
}
