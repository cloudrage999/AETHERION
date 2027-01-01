package api

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/docbuild"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// ---- documentation builds on the isolated build service (CAP-CQS-017, CAP-EXT-006) ----

func (s *Server) listDocBuilds(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.DocBuilds.List(r.Context(), tx, r.URL.Query().Get("repository"), before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) startDocBuild(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[docbuild.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		b, err := s.DocBuilds.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"build": b}, err
	})
}

func (s *Server) getDocBuild(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		b, err := s.DocBuilds.Get(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"build": b}, err
	})
}

// downloadDocBuild streams the generated site (a gzip tar) after checking its checksum.
func (s *Server) downloadDocBuild(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.QualityRead)
	if t == nil {
		return
	}
	var f io.ReadCloser
	var b *docbuild.Build
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		ff, bb, err := s.DocBuilds.OpenArtifact(r.Context(), tx, t.Org.ID, r.PathValue("id"))
		f, b = ff, bb
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	defer f.Close()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+b.Tool+`-`+b.ID+`.tar.gz"`)
	w.Header().Set("X-Aether-Artifact-Sha256", *b.ArtifactSHA256)
	w.Header().Set("Content-Length", strconv.FormatInt(*b.ArtifactBytes, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, f)
}

// workerPutDocArtifact stores the site a leased build.docs job generated.
func (s *Server) workerPutDocArtifact(w http.ResponseWriter, r *http.Request) {
	job, err := s.Engine.LeasedJob(r.Context(), r.PathValue("id"), workerID(r), jobAttempt(r))
	if err != nil {
		s.leaseErr(w, r, err)
		return
	}
	id, err := docbuild.BuildOfJob(job)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	sum, n, err := s.DocBuilds.StoreArtifact(r.Context(), job.TenantID, id, r.Body)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"sha256": sum, "bytes": n})
}
