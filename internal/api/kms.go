package api

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/secrets"
)

// ---- customer-managed keys (CAP-SEC-016) ----

func kmsFail(w http.ResponseWriter, r *http.Request, err error) {
	var ke *secrets.KMSError
	if errors.As(err, &ke) {
		code := map[int]string{400: "invalid", 409: "conflict", 424: "dependency_unavailable"}[ke.Code]
		if code == "" {
			code = "invalid"
		}
		httpx.Fail(w, r, httpx.Errorf(ke.Code, code, "%s", ke.Msg))
		return
	}
	httpx.Fail(w, r, err)
}

func (s *Server) getKMS(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	st, err := s.Secrets.KMS(r.Context(), t.Org.ID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"kms": st})
}

func (s *Server) kmsAudit(r *http.Request, t *tenantCtx, action string, payload map[string]any) {
	_ = s.DB.InTenant(r.Context(), t.Org.ID, func(tx pgx.Tx) error { return s.auditTx(r, tx, t, action, "org:"+t.Org.Slug, payload) })
}

// putKMS enables BYOK (or points it at another key) and re-encrypts the org's secrets.
func (s *Server) putKMS(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	in, ok := decodeInto[secrets.KMSConfig](w, r)
	if !ok {
		return
	}
	n, err := s.Secrets.EnableKMS(r.Context(), t.Org.ID, t.Org.CellID, t.actor(), in)
	if err != nil {
		kmsFail(w, r, err)
		return
	}
	s.kmsAudit(r, t, "kms.enabled", map[string]any{"addr": in.Addr, "mount": in.Mount, "key": in.Key, "secrets_reencrypted": n}) // never the token
	st, _ := s.Secrets.KMS(r.Context(), t.Org.ID)
	httpx.JSON(w, 200, map[string]any{"kms": st, "secrets_reencrypted": n})
}

func (s *Server) rotateKMS(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	v, err := s.Secrets.RotateKMS(r.Context(), t.Org.ID)
	if err != nil {
		kmsFail(w, r, err)
		return
	}
	s.kmsAudit(r, t, "kms.rotated", map[string]any{"kek_version": v})
	st, _ := s.Secrets.KMS(r.Context(), t.Org.ID)
	httpx.JSON(w, 200, map[string]any{"kms": st})
}

func (s *Server) deleteKMS(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	n, err := s.Secrets.DisableKMS(r.Context(), t.Org.ID)
	if err != nil {
		kmsFail(w, r, err)
		return
	}
	s.kmsAudit(r, t, "kms.disabled", map[string]any{"secrets_reencrypted": n})
	st, _ := s.Secrets.KMS(r.Context(), t.Org.ID)
	httpx.JSON(w, 200, map[string]any{"kms": st, "secrets_reencrypted": n})
}
