package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/benchmark"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// ENGINEERING BENCHMARK (CAP-NEX-031/032, CAP-REL-003).

func (s *Server) benchWorkloads(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"providers": s.Benchmarks.Workloads()}, nil
	})
}

func (s *Server) listBenchmarks(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Benchmarks.List(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createBenchmark(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[benchmark.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		b, err := s.Benchmarks.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"benchmark": b}, err
	})
}

func (s *Server) getBenchmark(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		b, err := s.Benchmarks.Get(r.Context(), tx, id)
		return map[string]any{"benchmark": b}, err
	})
}

func (s *Server) deleteBenchmark(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.QualityWrite)
	if t == nil {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error { return s.Benchmarks.Delete(r.Context(), tx, id) }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) runBenchmark(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in struct {
		ConfirmProduction bool `json:"confirm_production"`
	}
	if r.ContentLength > 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	s.opsTx(w, r, authz.QualityWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		prod := in.ConfirmProduction && t.can(authz.ChangeApprove)
		run, err := s.Benchmarks.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, prod, logx.RequestID(r.Context()))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) getBenchRun(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Benchmarks.GetRun(r.Context(), tx, id)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) benchRunReport(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.QualityRead)
	if t == nil {
		return
	}
	var md string
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		md, err = s.Benchmarks.Report(r.Context(), tx, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="benchmark-`+id+`.md"`)
	_, _ = w.Write([]byte(md))
}

func (s *Server) compareBenchRuns(w http.ResponseWriter, r *http.Request) {
	a, b := r.URL.Query().Get("a"), r.URL.Query().Get("b")
	if !ids.Valid(a) || !ids.Valid(b) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "a and b must be run ids"))
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Benchmarks.CompareRunIDs(r.Context(), tx, a, b)
	})
}
