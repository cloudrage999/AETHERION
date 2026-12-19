package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/dataset"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// Datasets (CAP-AIC-010).

func (s *Server) listDatasets(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Datasets.List(r.Context(), tx, t.actor(), t.can(authz.OrgAdmin))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createDataset(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[dataset.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Datasets.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"dataset": d}, err
	})
}

func (s *Server) getDataset(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Datasets.Get(r.Context(), tx, r.PathValue("id"), t.actor(), t.can(authz.OrgAdmin))
		return map[string]any{"dataset": d}, err
	})
}

func (s *Server) snapshotDataset(w http.ResponseWriter, r *http.Request) {
	// The body is optional: {"note": "..."}.
	var in struct {
		Note string `json:"note"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "invalid JSON body: %v", err))
		return
	}
	s.opsTx(w, r, authz.DataManage, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		v, err := s.Datasets.Snapshot(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Note, t.can(authz.OrgAdmin), logx.RequestID(r.Context()))
		return map[string]any{"version": v}, err
	})
}

func (s *Server) compareDatasetVersions(w http.ResponseWriter, r *http.Request) {
	from, err1 := strconv.Atoi(r.URL.Query().Get("from"))
	to, err2 := strconv.Atoi(r.URL.Query().Get("to"))
	if err1 != nil || err2 != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "from and to must be version numbers"))
		return
	}
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Datasets.Compare(r.Context(), tx, r.PathValue("id"), t.actor(), t.can(authz.OrgAdmin), from, to)
		return map[string]any{"diff": d}, err
	})
}
