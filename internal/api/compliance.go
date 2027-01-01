package api

import (
	"bytes"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/compliance"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Compliance API (CAP-SEC-010/011/020/026/027).

// exportAudit returns a signed JSON-lines audit export (verify offline with `aeth audit verify-export`).
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.AuditRead)
	if t == nil {
		return
	}
	from, _ := strconv.ParseInt(r.URL.Query().Get("from_seq"), 10, 64)
	to, _ := strconv.ParseInt(r.URL.Query().Get("to_seq"), 10, 64)
	var buf bytes.Buffer
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		_, err := s.Compliance.Export(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), from, to, &buf)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-export-`+t.Org.Slug+`.jsonl"`)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) listAnchors(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Compliance.Anchors(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createAnchor(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		PublishedRef string `json:"published_ref"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ComplianceManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Compliance.CreateAnchor(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.PublishedRef)
		return map[string]any{"anchor": a}, err
	})
}

func (s *Server) verifyAnchors(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Compliance.VerifyAnchors(r.Context(), tx, t.Org.ID)
	})
}

func (s *Server) getRetentionSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		st, err := s.Compliance.GetSettings(r.Context(), tx)
		return map[string]any{"settings": st}, err
	})
}

func (s *Server) putRetentionSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[compliance.SettingsInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ComplianceManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		st, err := s.Compliance.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"settings": st}, err
	})
}

func (s *Server) applyComplianceRetention(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.ComplianceManage)
	if t == nil {
		return
	}
	res, err := s.Compliance.ApplyRetention(r.Context(), t.Org.ID, t.Org.CellID, t.actor(), time.Now().UTC())
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"result": res})
}

func (s *Server) compliancePosture(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Compliance.Posture(r.Context(), tx, t.Org.ID)
	})
}

func (s *Server) complianceControls(w http.ResponseWriter, r *http.Request) {
	if t := s.org(w, r, authz.ComplianceRead); t == nil {
		return
	}
	fws := make([]map[string]any, 0, len(compliance.Frameworks))
	for _, f := range compliance.Frameworks {
		fws = append(fws, map[string]any{"id": f.ID, "name": f.Name, "version": f.Version, "clauses": f.Clauses})
	}
	httpx.JSON(w, 200, map[string]any{"controls": compliance.Controls(), "frameworks": fws})
}

func (s *Server) complianceFrameworks(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Compliance.FrameworkReport(r.Context(), tx, t.Org.ID)
	})
}

func (s *Server) listAssessments(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Compliance.Assessments(r.Context(), tx, before, httpx.QueryInt(r, "limit", 50, 1, 200))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createAssessment(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Compliance.Assess(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor())
		return map[string]any{"assessment": a}, err
	})
}

func (s *Server) getAssessment(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Compliance.GetAssessment(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"assessment": a}, err
	})
}
