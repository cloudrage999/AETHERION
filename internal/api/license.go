package api

import (
	"errors"
	"io"
	"net/http"

	"github.com/aetherion/aetherion/internal/license"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// ---- installation subscription (CAP-ADM-005, non-billing) ----

func (s *Server) licenseAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	p := principal(r)
	if p == nil || !p.PlatformAdmin {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only platform administrators manage the installation's subscription"))
		return "", false
	}
	return p.Actor(), true
}

func (s *Server) licenseReply(w http.ResponseWriter, r *http.Request, st *license.Status, err error) {
	if errors.Is(err, license.ErrInvalid) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_license", "%s", err.Error()))
		return
	}
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, st)
}

func (s *Server) getLicense(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.licenseAdmin(w, r); !ok {
		return
	}
	st, err := s.License.Status(r.Context())
	s.licenseReply(w, r, st, err)
}

func (s *Server) putLicense(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.licenseAdmin(w, r)
	if !ok {
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "bad_request", "cannot read the license document"))
		return
	}
	st, err := s.License.Install(r.Context(), actor, b)
	s.licenseReply(w, r, st, err)
}

func (s *Server) deleteLicense(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.licenseAdmin(w, r)
	if !ok {
		return
	}
	st, err := s.License.Remove(r.Context(), actor)
	s.licenseReply(w, r, st, err)
}
