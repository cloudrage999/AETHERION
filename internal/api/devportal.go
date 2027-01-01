package api

import (
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/devportal"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

func (s *Server) listAPIs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DevPortal.APIs(r.Context(), tx, q.Get("service_id"), q.Get("q"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createAPI(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[devportal.APIInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.DevPortal.CreateAPI(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"api": a}, err
	})
}

func (s *Server) exploreAPI(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.DevPortal.Explore(r.Context(), tx, r.PathValue("api"), r.URL.Query().Get("version"))
	})
}

func (s *Server) listAPIVersions(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DevPortal.Versions(r.Context(), tx, r.PathValue("api"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

// importAPIVersion takes the raw OpenAPI document (JSON or YAML) as the request body.
func (s *Server) importAPIVersion(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20+1))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_request", "could not read the document"))
		return
	}
	failOnBreaking := r.URL.Query().Get("fail_on_breaking") == "true"
	s.opsTx(w, r, authz.DevPortalWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		v, err := s.DevPortal.ImportVersion(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("api"), body, failOnBreaking)
		return map[string]any{"version": v}, err
	})
}

func (s *Server) listContractRuns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DevPortal.ContractRuns(r.Context(), tx, r.PathValue("api"), before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) checkContract(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[devportal.ContractInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.DevPortal.CheckContract(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("api"), in)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) recordCommits(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Commits []devportal.Commit `json:"commits"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.DevPortal.RecordCommits(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Commits)
		return map[string]any{"recorded": n}, err
	})
}

func (s *Server) traceIssue(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.DevPortal.TraceIssue(r.Context(), tx, q.Get("issue"), q.Get("repo"))
	})
}

func (s *Server) listRepos(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DevPortal.Repos(r.Context(), tx, r.URL.Query().Get("q"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) listDependencies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DevPortal.Dependencies(r.Context(), tx, q.Get("q"), q.Get("drift") == "true")
		return map[string]any{"items": out}, err
	})
}

func (s *Server) devDashboard(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.DevPortal.Dashboard(r.Context(), tx, t.P.UserID)
	})
}

func (s *Server) architecture(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DevPortalRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		nodes, edges, err := s.DevPortal.Architecture(r.Context(), tx)
		return map[string]any{"nodes": nodes, "edges": edges}, err
	})
}

func (s *Server) exportOrg(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		w.Header().Set("Content-Disposition", `attachment; filename="aetherion-export-`+t.Org.Slug+`.json"`)
		return s.DevPortal.Export(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.Org.Slug)
	})
}
