package api

import (
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/supplychain"
	"github.com/aetherion/aetherion/pkg/attest"
)

// Supply-chain API (CAP-SEC-021/022/023/024/025).

func (s *Server) listArtifacts(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SupplyChain.Artifacts(r.Context(), tx, r.URL.Query().Get("q"), before, httpx.QueryInt(r, "limit", 100, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createArtifact(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[supplychain.ArtifactInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, created, err := s.SupplyChain.CreateArtifact(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"artifact": a, "created": created}, err
	})
}

func (s *Server) getArtifact(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.SupplyChain.GetArtifact(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		sigs, err := s.SupplyChain.Signatures(r.Context(), tx, t.Org.ID, a)
		if err != nil {
			return nil, err
		}
		atts, err := s.SupplyChain.Attestations(r.Context(), tx, t.Org.ID, a)
		return map[string]any{"artifact": a, "signatures": sigs, "attestations": atts}, err
	})
}

func (s *Server) uploadSBOM(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, supplychain.MaxSBOMBytes+1))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "could not read SBOM: %v", err))
		return
	}
	s.opsTx(w, r, authz.SupplyChainWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		b, diff, err := s.SupplyChain.UploadSBOM(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), raw)
		return map[string]any{"sbom": b, "diff": diff}, err
	})
}

func (s *Server) artifactComponents(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SupplyChain.Components(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) artifactVulnerabilities(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SupplyChain.Vulnerabilities(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) artifactLicenses(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.SupplyChain.GetPolicy(r.Context(), tx)
		if err != nil {
			return nil, err
		}
		out, counts, err := s.SupplyChain.Licenses(r.Context(), tx, r.PathValue("id"), p)
		return map[string]any{"items": out, "counts": counts}, err
	})
}

func (s *Server) signArtifact(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		sig, err := s.SupplyChain.Sign(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"signature": sig}, err
	})
}

func (s *Server) attestArtifact(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[supplychain.AttestInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.SupplyChain.Attest(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"attestation": a}, err
	})
}

func (s *Server) importAttestation(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Envelope *attest.Envelope `json:"envelope"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.SupplyChain.ImportAttestation(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Envelope)
		return map[string]any{"attestation": a}, err
	})
}

func (s *Server) getAttestation(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.SupplyChain.GetArtifact(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		at, err := s.SupplyChain.GetAttestation(r.Context(), tx, t.Org.ID, a, r.PathValue("aid"))
		return map[string]any{"attestation": at}, err
	})
}

func (s *Server) verifyArtifact(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.SupplyChain.Verify(r.Context(), tx, t.Org.ID, r.PathValue("id"))
		return map[string]any{"decision": d}, err
	})
}

func (s *Server) listAdvisories(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SupplyChain.Advisories(r.Context(), tx, r.URL.Query().Get("q"), r.URL.Query().Get("before"), httpx.QueryInt(r, "limit", 100, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) importAdvisories(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "could not read advisories: %v", err))
		return
	}
	list, err := supplychain.ParseAdvisories(raw)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	s.opsTx(w, r, authz.SupplyChainWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.SupplyChain.ImportAdvisories(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), list)
	})
}

func (s *Server) listVulnExceptions(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SupplyChain.Exceptions(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createVulnException(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[supplychain.ExceptionInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := s.SupplyChain.CreateException(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"exception": e}, err
	})
}

func (s *Server) getSupplyChainPolicy(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.SupplyChain.GetPolicy(r.Context(), tx)
		return map[string]any{"policy": p}, err
	})
}

func (s *Server) putSupplyChainPolicy(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[supplychain.Policy](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.SupplyChainManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.SupplyChain.PutPolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"policy": p}, err
	})
}

func (s *Server) whereUsed(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SupplyChain.WhereUsed(r.Context(), tx, r.URL.Query().Get("q"))
		return map[string]any{"items": out}, err
	})
}
