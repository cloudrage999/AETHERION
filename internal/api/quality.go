package api

import (
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/quality"
)

// Code quality API (CAP-CQS-*, CAP-INT-065..075).

func qualityTarget(r *http.Request) quality.Target {
	q := r.URL.Query()
	return quality.Target{Repo: q.Get("repo"), Commit: q.Get("commit"), RunID: q.Get("run_id")}
}

func readReport(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, quality.MaxReportBytes+1))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "could not read report: %v", err))
		return nil, false
	}
	return raw, true
}

func (s *Server) uploadQualityScan(w http.ResponseWriter, r *http.Request) {
	raw, ok := readReport(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.QualityWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sc, err := s.Quality.Upload(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), qualityTarget(r), q.Get("format"), q.Get("tool"), q.Get("category"), raw)
		return map[string]any{"scan": sc}, err
	})
}

func (s *Server) listQualityScans(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.Scans(r.Context(), tx, r.URL.Query().Get("repo"), r.URL.Query().Get("commit"), before, httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) getQualityScan(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sc, err := s.Quality.GetScan(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"scan": sc}, err
	})
}

func (s *Server) listQualityFindings(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := quality.FindingFilter{Before: before, ScanID: q.Get("scan_id"), Repo: q.Get("repo"), Commit: q.Get("commit"), Severity: q.Get("severity"), Status: q.Get("status"), Category: q.Get("category"), NewOnly: q.Get("new") == "true", Limit: httpx.QueryInt(r, "limit", 500, 1, 5000)}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.Findings(r.Context(), tx, f)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) listQualitySuppressions(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.Suppressions(r.Context(), tx, r.URL.Query().Get("repo"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createQualitySuppression(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[quality.SuppressionInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sp, err := s.Quality.Suppress(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"suppression": sp}, err
	})
}

func (s *Server) revokeQualitySuppression(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"revoked": true}, s.Quality.RevokeSuppression(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) uploadCoverage(w http.ResponseWriter, r *http.Request) {
	raw, ok := readReport(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Quality.UploadCoverage(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), qualityTarget(r), raw)
		return map[string]any{"coverage": c}, err
	})
}

func (s *Server) coverageTrend(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.CoverageTrend(r.Context(), tx, r.URL.Query().Get("repo"), before, httpx.QueryInt(r, "limit", 30, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) getQualityGate(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		g, err := s.Quality.GetGate(r.Context(), tx)
		return map[string]any{"gate": g}, err
	})
}

func (s *Server) putQualityGate(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[quality.Gate](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		g, err := s.Quality.PutGate(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"gate": g}, err
	})
}

func (s *Server) evaluateQuality(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Quality.Evaluate(r.Context(), tx, r.URL.Query().Get("repo"), r.URL.Query().Get("commit"))
	})
}

// ---- load tests (CAP-CQS-016) ----

func (s *Server) uploadLoadTest(w http.ResponseWriter, r *http.Request) {
	raw, ok := readReport(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		lt, err := s.Quality.UploadLoadTest(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), qualityTarget(r), r.URL.Query().Get("name"), raw)
		return map[string]any{"load_test": lt}, err
	})
}

func (s *Server) listLoadTests(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.LoadTests(r.Context(), tx, r.URL.Query().Get("repo"), r.URL.Query().Get("name"), httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": out}, err
	})
}

// ---- API contracts (CAP-CQS-014) ----

func (s *Server) uploadContract(w http.ResponseWriter, r *http.Request) {
	raw, ok := readReport(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Quality.UploadContract(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), qualityTarget(r), r.URL.Query().Get("name"), raw)
		return map[string]any{"contract": c}, err
	})
}

func (s *Server) listContracts(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.Contracts(r.Context(), tx, r.URL.Query().Get("repo"), r.URL.Query().Get("name"), before, httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) getContract(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Quality.GetContract(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"contract": c}, err
	})
}

// ---- CPU profiles (CAP-INT-076) ----

func (s *Server) uploadProfile(w http.ResponseWriter, r *http.Request) {
	raw, ok := readReport(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Quality.UploadProfile(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), qualityTarget(r), r.URL.Query().Get("name"), r.URL.Query().Get("format"), raw)
		return map[string]any{"profile": p}, err
	})
}

func (s *Server) listProfiles(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Quality.Profiles(r.Context(), tx, r.URL.Query().Get("repo"), r.URL.Query().Get("name"), before, httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) getProfile(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.QualityRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Quality.GetProfile(r.Context(), tx, r.PathValue("id"))
	})
}
