package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/federation"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// SAML 2.0 single sign-on (CAP-TEN-009, CAP-INT-003). Sign-in ends in the same one-time code
// exchange as OIDC (POST /api/v1/auth/oidc/exchange).

func (s *Server) getSAML(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.Federation.GetSAMLConfig(r.Context(), tx)
		return map[string]any{"saml": c, "service_provider": federation.SAMLEndpointsFor(s.publicBase(r), t.Org.Slug)}, err
	})
}

func (s *Server) putSAML(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[federation.SAMLConfig](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := ownerSetsIdentity(t); err != nil {
			return nil, err
		}
		c, err := s.Federation.PutSAMLConfig(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"saml": c, "service_provider": federation.SAMLEndpointsFor(s.publicBase(r), t.Org.Slug)}, err
	})
}

func (s *Server) deleteSAML(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"deleted": true}, s.Federation.DeleteSAMLConfig(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor())
	})
}

func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request) {
	b, err := s.Federation.SAMLMetadata(r.Context(), r.PathValue("org"), s.publicBase(r))
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(b)
}

func (s *Server) samlStart(w http.ResponseWriter, r *http.Request) {
	u, err := s.Federation.SAMLStart(r.Context(), r.PathValue("org"), s.publicBase(r), r.URL.Query().Get("redirect"), s.ssoBrowser(w, r))
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	http.Redirect(w, r, u, http.StatusFound)
}

// samlACS receives the IdP's POST and sends the browser back to the console with a one-time code.
func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	res, err := s.Federation.SAMLACS(r.Context(), r, r.PathValue("org"), s.publicBase(r))
	if err != nil {
		var fe *federation.Error
		msg := "sign-in failed"
		if errors.As(err, &fe) {
			msg = fe.Msg
		} else {
			logx.From(r.Context()).Error("saml acs failed", "err", err)
		}
		http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}
	sep := "?"
	if strings.Contains(res.Redirect, "?") {
		sep = "&"
	}
	http.Redirect(w, r, res.Redirect+sep+"sso_code="+url.QueryEscape(res.Code), http.StatusSeeOther)
}
