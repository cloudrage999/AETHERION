package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/evidencevault"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// Customer-controlled evidence vault (CAP-XPR-008).

func (s *Server) getEvidenceVault(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EvidenceVault.Summary(r.Context(), tx, t.Org.ID)
	})
}

func (s *Server) putEvidenceVault(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[evidencevault.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EvidenceVault.Put(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) backfillEvidenceVault(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceManage, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.EvidenceVault.Backfill(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor())
		return map[string]any{"queued": n}, err
	})
}

func (s *Server) verifyEvidenceVault(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceManage, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		n, err := s.EvidenceVault.Verify(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor())
		return map[string]any{"queued": n}, err
	})
}

func (s *Server) getEvidenceVaultCopy(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ComplianceRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EvidenceVault.GetCopy(r.Context(), tx, r.PathValue("id"))
	})
}

// workerEvidenceBlob streams the evidence bundle of an evidence.vault_copy job.
func (s *Server) workerEvidenceBlob(w http.ResponseWriter, r *http.Request) {
	job, err := s.Engine.LeasedJob(r.Context(), r.PathValue("id"), workerID(r), jobAttempt(r))
	if err != nil {
		s.leaseErr(w, r, err)
		return
	}
	b, err := s.EvidenceVault.BlobFor(r.Context(), job)
	if err != nil {
		if !httpx.Unavailable(err) {
			err = httpx.Errorf(404, "not_found", "no evidence for this job")
		}
		httpx.Fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}
