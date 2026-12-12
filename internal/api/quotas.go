package api

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/quota"
)

// ---- organization quotas (CAP-FIN-005) ----

// orgQuotas shows an organization its quotas and usage. Members can read; nobody in the
// organization can change them.
func (s *Server) orgQuotas(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgRead)
	if t == nil {
		return
	}
	var out []quota.Entry
	if err := s.DB.InTenant(r.Context(), t.Org.ID, func(tx pgx.Tx) error {
		var err error
		out, err = quota.List(r.Context(), tx, t.Org.ID)
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

// setOrgQuotas is for platform administrators: the operator decides what each organization
// may consume.
func (s *Server) setOrgQuotas(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) {
		return
	}
	in, ok := decodeInto[struct {
		Limits map[string]*int64 `json:"limits"`
	}](w, r)
	if !ok {
		return
	}
	if len(in.Limits) == 0 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "limits required, for example {\"limits\":{\"connections\":20}}; null removes a limit"))
		return
	}
	actor := principal(r).Actor()
	var out []quota.Entry
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var id, cell string
		if err := tx.QueryRow(r.Context(), `SELECT id::text, cell_id FROM organizations WHERE slug=$1`, r.PathValue("org")).Scan(&id, &cell); err != nil {
			return httpx.ErrNotFound
		}
		if err := quota.Set(r.Context(), tx, id, actor, in.Limits); err != nil {
			return httpx.Errorf(400, "invalid", "%v", err)
		}
		if _, err := audit.Append(r.Context(), tx, id, cell, audit.Entry{Actor: actor, ActorKind: "user", Action: "quota.set", Target: "org:" + r.PathValue("org"),
			Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: map[string]any{"limits": in.Limits}}); err != nil {
			return err
		}
		var err error
		out, err = quota.List(r.Context(), tx, id)
		return err
	})
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			httpx.Fail(w, r, he)
			return
		}
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}
