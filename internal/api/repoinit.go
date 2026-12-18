package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/repoinit"
)

// Repository initialization (CAP-S2P-006, CAP-S2P-011).

func (s *Server) previewRepoInit(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[repoinit.Spec](w, r)
	if !ok {
		return
	}
	if t := s.org(w, r, authz.DeliveryRead); t == nil {
		return
	}
	out, err := repoinit.Preview(in)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}

func (s *Server) createRepoInit(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[repoinit.Spec](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.RepoInits.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) listRepoInits(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		l, err := s.RepoInits.List(r.Context(), tx)
		return map[string]any{"items": orEmpty(l)}, err
	})
}

func (s *Server) getRepoInit(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.RepoInits.Get(r.Context(), tx, r.PathValue("id"))
	})
}
