package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/canonical"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// The canonical resource model (CAP-RES-013).

type canonicalKind struct {
	canonical.Kind
	Count     int            `json:"count"`
	PerSource map[string]int `json:"per_source"`
}

func (s *Server) canonicalKinds(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.InventoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out := make([]canonicalKind, 0, len(canonical.Kinds))
		populated := 0
		for _, k := range canonical.Kinds {
			per, n, err := canonical.Count(r.Context(), tx, k)
			if err != nil {
				return nil, err
			}
			if n > 0 {
				populated++
			}
			out = append(out, canonicalKind{Kind: k, Count: n, PerSource: per})
		}
		return map[string]any{"kinds": out, "coverage": map[string]int{"kinds": len(out), "with_sources": len(out), "populated": populated}}, nil
	})
}

func (s *Server) canonicalEntities(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.InventoryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		k, ok := canonical.Find(r.PathValue("kind"))
		if !ok {
			return nil, httpx.Errorf(404, "not_found", "unknown canonical kind %s", r.PathValue("kind"))
		}
		items, err := canonical.List(r.Context(), tx, k, httpx.QueryInt(r, "limit", 100, 1, 1000))
		return map[string]any{"kind": k, "items": items}, err
	})
}
