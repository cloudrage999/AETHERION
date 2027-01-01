package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/secrets"
)

// Which organizations may use installation-wide secret references (internal/secrets/grants.go).
// Only platform administrators decide, from an interactive session.

func (s *Server) secretGrantAdmin(w http.ResponseWriter, r *http.Request) bool {
	if p := principal(r); p == nil || !p.PlatformAdmin {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only platform administrators decide which organizations may use the installation's secrets"))
		return false
	}
	return true
}

func (s *Server) listSecretGrants(w http.ResponseWriter, r *http.Request) {
	if !s.secretGrantAdmin(w, r) {
		return
	}
	var out []secrets.Grant
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		out, err = secrets.ListGrants(r.Context(), tx, r.URL.Query().Get("org"))
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) auditGrant(r *http.Request, tx pgx.Tx, tenantID, action, pattern, reason string) error {
	var cell string
	if err := tx.QueryRow(r.Context(), `SELECT cell_id FROM organizations WHERE id=$1`, tenantID).Scan(&cell); err != nil {
		return err
	}
	_, err := audit.Append(r.Context(), tx, tenantID, cell, audit.Entry{Actor: principal(r).Actor(), ActorKind: "user", Action: action, Target: "secret-ref:" + pattern,
		Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: map[string]any{"pattern": pattern, "reason": reason}})
	return err
}

func (s *Server) addSecretGrant(w http.ResponseWriter, r *http.Request) {
	if !s.secretGrantAdmin(w, r) {
		return
	}
	in, ok := decodeInto[struct {
		Org     string `json:"org"`
		Pattern string `json:"pattern"`
		Reason  string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	if !secrets.ValidPattern(in.Pattern) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "pattern must be one env:, vault: or plugin: reference, or a prefix of references ending in *"))
		return
	}
	if in.Reason == "" || len(in.Reason) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "reason is required (max 500 characters)"))
		return
	}
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var tenant string
		if err := tx.QueryRow(r.Context(), `SELECT id::text FROM organizations WHERE slug=$1`, in.Org).Scan(&tenant); err != nil {
			return db.NotFound(err)
		}
		if err := secrets.AddGrant(r.Context(), tx, tenant, in.Pattern, in.Reason, principal(r).Actor()); err != nil {
			return err
		}
		return s.auditGrant(r, tx, tenant, "secret_ref.grant", in.Pattern, in.Reason)
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"org": in.Org, "pattern": in.Pattern})
}

func (s *Server) removeSecretGrant(w http.ResponseWriter, r *http.Request) {
	if !s.secretGrantAdmin(w, r) {
		return
	}
	id := r.PathValue("id")
	if !ids.Valid(id) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		tenant, pattern, err := secrets.RemoveGrant(r.Context(), tx, id)
		if err != nil {
			return err
		}
		return s.auditGrant(r, tx, tenant, "secret_ref.revoke", pattern, "")
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}
