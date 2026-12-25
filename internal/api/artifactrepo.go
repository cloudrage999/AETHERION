package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/artifactrepo"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// Artifact repositories (CAP-DEL-005).

func (s *Server) listArtifactRepos(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		xs, err := s.ArtifactRepos.List(r.Context(), tx)
		return map[string]any{"items": xs}, err
	})
}

func (s *Server) createArtifactRepo(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[artifactrepo.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.ArtifactRepos.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getArtifactRepo(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.ArtifactRepos.View(r.Context(), tx, r.PathValue("id"))
	})
}

// importArtifactRepoTag registers a tag's digest as a supply-chain artifact.
func (s *Server) importArtifactRepoTag(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Tag string `json:"tag"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.ArtifactRepos.Import(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Tag)
	})
}

func (s *Server) planArtifactRetention(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.ArtifactRepos.Retain(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"), false, "")
	})
}

// applyArtifactRetention requests one delete change per unprotected image.
func (s *Server) applyArtifactRetention(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if !t.can(authz.ChangeCreate) {
			return nil, httpx.Errorf(403, "forbidden", "retention creates changes and needs %s", authz.ChangeCreate)
		}
		return s.ArtifactRepos.Retain(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"), true, logx.RequestID(r.Context()))
	})
}
