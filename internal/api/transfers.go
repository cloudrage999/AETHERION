package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/transfer"
)

// ---- server-to-server transfers (CAP-TRF-001..004) ----

func (s *Server) listTransfers(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Transfers.List(r.Context(), tx, r.URL.Query().Get("status"), httpx.QueryInt(r, "limit", 50, 1, 500))
		if err != nil {
			return nil, err
		}
		used, err := s.Transfers.UsedToday(r.Context(), tx)
		return map[string]any{"items": out, "bytes_last_24h": used}, err
	})
}

func (s *Server) startTransfer(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[transfer.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getTransfer(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.Get(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) cancelTransfer(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) getTransferSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.GetSettings(r.Context(), tx)
	})
}

func (s *Server) putTransferSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[transfer.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}
