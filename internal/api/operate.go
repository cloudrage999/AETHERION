package api

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/aetherion/aetherion/internal/attention"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/metrics"
)

// What waits for a person (internal/attention) and change freezes (internal/change/freeze.go).

func (s *Server) listAttention(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return attention.List(r.Context(), tx, attention.Viewer{UserID: t.P.UserID, Actor: t.actor(), Role: t.Role, Can: t.can})
	})
}

func (s *Server) listFreezes(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ChangeRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Changes.Freezes(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createFreeze(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[change.FreezeInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicyManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		f, err := s.Changes.CreateFreeze(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		if err != nil {
			return nil, err
		}
		return f, s.auditTx(r, tx, t, "change_freeze.create", "change-freeze:"+f.ID,
			map[string]any{"name": f.Name, "reason": f.Reason, "environments": f.Environments, "starts_at": f.StartsAt, "ends_at": f.EndsAt})
	})
}

func (s *Server) endFreeze(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	in, ok := decodeInto[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.PolicyManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		f, err := s.Changes.EndFreeze(r.Context(), tx, id, t.actor(), in.Reason)
		if err != nil {
			return nil, err
		}
		return f, s.auditTx(r, tx, t, "change_freeze.end", "change-freeze:"+id, map[string]any{"name": f.Name, "reason": in.Reason})
	})
}

// metrics serves Prometheus metrics. They name organizations' activity only in numbers, but still
// tell a stranger what is installed and how busy it is, so an exposed installation sets a token.
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	if want := s.Cfg.MetricsToken; want != "" {
		got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			httpx.Fail(w, r, httpx.Errorf(401, "unauthorized", "metrics need the bearer token AETHER_METRICS_TOKEN"))
			return
		}
	}
	promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
}
