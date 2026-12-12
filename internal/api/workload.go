package api

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/workload"
)

// ---- workload identity (CAP-SEC-019) ----

// TLSConfig is the server TLS configuration: the serving certificate, and the workload CA for
// verifying worker client certificates (asked for, never required, so browsers are unaffected).
func (s *Server) TLSConfig(ctx context.Context, cert tls.Certificate) (*tls.Config, error) {
	pool, err := s.Workload.Pool(ctx)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}, nil
}

func workloadErr(err error) error {
	var we *workload.Error
	if errors.As(err, &we) {
		code := map[int]string{400: "invalid", 401: "unauthenticated", 403: "forbidden", 404: "not_found", 409: "conflict"}[we.Code]
		if code == "" {
			code = "invalid"
		}
		return httpx.Errorf(we.Code, code, "%s", we.Msg)
	}
	return err
}

// workerEnroll redeems a single-use enrollment token for a first client certificate. The
// token is the only credential, so the request carries no other authentication.
func (s *Server) workerEnroll(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Token    string `json:"token"`
		WorkerID string `json:"worker_id"`
		CSR      string `json:"csr"`
	}](w, r)
	if !ok {
		return
	}
	iss, err := s.Workload.Enroll(r.Context(), in.Token, in.WorkerID, in.CSR)
	if err != nil {
		httpx.Fail(w, r, workloadErr(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, iss)
}

// workerRenew issues a fresh certificate to a worker that presents its current one.
func (s *Server) workerRenew(w http.ResponseWriter, r *http.Request) {
	cert := clientCert(r)
	if cert == nil {
		httpx.Fail(w, r, httpx.Errorf(401, "unauthenticated", "renewal needs the current workload certificate over mutual TLS"))
		return
	}
	in, ok := decodeInto[struct {
		CSR string `json:"csr"`
	}](w, r)
	if !ok {
		return
	}
	iss, err := s.Workload.Renew(r.Context(), cert, in.CSR)
	if err != nil {
		httpx.Fail(w, r, workloadErr(err))
		return
	}
	httpx.JSON(w, 200, iss)
}

func (s *Server) platformAdmin(w http.ResponseWriter, r *http.Request) bool {
	if p := principal(r); p == nil || !p.PlatformAdmin {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only platform administrators manage workers"))
		return false
	}
	return true
}

func (s *Server) listWorkers(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) {
		return
	}
	ws, err := s.Workload.List(r.Context())
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	_, caPEM, err := s.Workload.CA(r.Context())
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	mode := s.Cfg.WorkerAuth
	if mode == "" {
		mode = "token"
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(ws), "worker_auth": mode, "ca_certificate": string(caPEM), "trust_domain": s.Workload.TrustDomain()})
}

func (s *Server) createWorkerEnrollment(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) {
		return
	}
	in, ok := decodeInto[struct {
		WorkerID   string `json:"worker_id"`
		TTLMinutes int    `json:"ttl_minutes"`
	}](w, r)
	if !ok {
		return
	}
	if in.TTLMinutes == 0 {
		in.TTLMinutes = 60
	}
	e, err := s.Workload.CreateEnrollment(r.Context(), principal(r).Actor(), in.WorkerID, time.Duration(in.TTLMinutes)*time.Minute)
	if err != nil {
		httpx.Fail(w, r, workloadErr(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 201, map[string]any{"enrollment": e})
}

func (s *Server) revokeWorker(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) {
		return
	}
	if err := s.Workload.Revoke(r.Context(), principal(r).Actor(), r.PathValue("id")); err != nil {
		httpx.Fail(w, r, workloadErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"revoked": r.PathValue("id")})
}

// ---- edge agents (CAP-KRN-003) ----

func (s *Server) listEdgeAgents(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	ws, err := s.Workload.EdgeAgents(r.Context(), t.Org.ID)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if ws == nil {
		ws = []workload.Worker{}
	}
	httpx.JSON(w, 200, map[string]any{"items": ws})
}

func (s *Server) createEdgeEnrollment(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	in, ok := decodeInto[struct {
		WorkerID   string `json:"worker_id"`
		Site       string `json:"site"`
		TTLMinutes int    `json:"ttl_minutes"`
	}](w, r)
	if !ok {
		return
	}
	if in.TTLMinutes == 0 {
		in.TTLMinutes = 60
	}
	e, err := s.Workload.CreateEdgeEnrollment(r.Context(), t.actor(), t.Org.ID, in.Site, in.WorkerID, time.Duration(in.TTLMinutes)*time.Minute)
	if err != nil {
		httpx.Fail(w, r, workloadErr(err))
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		return s.auditTx(r, tx, t, "edge_agent.enrollment_created", "worker:"+in.WorkerID, map[string]any{"site": in.Site, "expires_at": e.ExpiresAt})
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 201, map[string]any{"enrollment": e})
}

func (s *Server) revokeEdgeAgent(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	id := r.PathValue("id")
	if err := s.Workload.RevokeEdge(r.Context(), t.actor(), t.Org.ID, id); err != nil {
		httpx.Fail(w, r, workloadErr(err))
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		return s.auditTx(r, tx, t, "edge_agent.revoked", "worker:"+id, nil)
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"revoked": id})
}
