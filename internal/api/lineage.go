package api

import (
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/lineage"
)

// Data lineage (CAP-DAT-012, CAP-MIG-011).

func (s *Server) ingestLineage(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[lineage.RunEvent](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DataWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Lineage.Ingest(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) lineageGraph(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	depth, _ := strconv.Atoi(q.Get("depth"))
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Lineage.Query(r.Context(), tx, q.Get("namespace"), q.Get("name"), q.Get("direction"), depth)
	})
}

func (s *Server) lineageDatasets(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DataRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Lineage.Datasets(r.Context(), tx, r.URL.Query().Get("q"))
		return map[string]any{"datasets": d}, err
	})
}
