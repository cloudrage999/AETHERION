package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/envguard"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// Environment guardrails: budget, network policy and identity (CAP-ENV-011).

func (s *Server) getEnvironmentGuardrails(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.EnvironmentRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EnvGuard.Get(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) setEnvironmentBudget(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[envguard.BudgetInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.EnvironmentWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if !t.can(authz.CostWrite) {
			return nil, httpx.Errorf(403, "forbidden", "setting a budget needs cost:write")
		}
		return s.EnvGuard.SetBudget(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("id"), in)
	})
}

func (s *Server) setEnvironmentNetwork(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[envguard.NetworkPolicy](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.EnvironmentWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EnvGuard.SetNetwork(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, logx.RequestID(r.Context()), r.PathValue("id"), in)
	})
}

func (s *Server) removeEnvironmentNetwork(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.EnvironmentWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EnvGuard.RemoveNetwork(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, logx.RequestID(r.Context()), r.PathValue("id"))
	})
}

// createEnvironmentIdentity creates the environment's service account (a system transaction,
// since users are global) and then issues and stores its token in the organisation's
// transaction. If the second step fails, the account is disabled again.
func (s *Server) createEnvironmentIdentity(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Role    string `json:"role"`
		TTLDays int    `json:"ttl_days"`
	}](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	if !t.can(authz.MembersManage) || t.P.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "an environment identity is a service account: it needs members:manage and a signed-in user"))
		return
	}
	if in.Role == "" {
		in.Role = "viewer"
	}
	maxDays := s.settings(r, t).MaxTokenTTLDays
	if in.TTLDays == 0 {
		in.TTLDays = min(30, maxDays)
	}
	id := r.PathValue("id")
	var env *environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		env, err = s.EnvGuard.CheckIdentity(r.Context(), tx, id, in.Role, in.TTLDays, maxDays)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	name := envguard.IdentityName(env.Name)
	var accountID string
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		// A previous identity of the same environment is re-enabled rather than duplicated.
		err := tx.QueryRow(r.Context(), `UPDATE users SET disabled=false, disabled_at=NULL WHERE kind='service' AND service_tenant_id=$1 AND display_name=$2 RETURNING id`,
			t.Org.ID, "service:"+name).Scan(&accountID)
		if errors.Is(err, pgx.ErrNoRows) {
			a, err := s.Identity.CreateServiceAccount(r.Context(), tx, t.Org.ID, t.Org.Slug, name, "Workload identity of environment "+env.Name, t.P.UserID)
			if err != nil {
				return err
			}
			accountID = a.ID
		} else if err != nil {
			return err
		}
		if err := tenancy.UpsertMember(r.Context(), tx, t.Org.ID, t.Org.CellID, accountID, in.Role); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "environment.identity_create", "user:"+accountID, map[string]any{"environment": id, "role": in.Role})
	})
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var out any
	err = s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.EnvGuard.AttachIdentity(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, env, accountID, in.Role, time.Duration(in.TTLDays)*24*time.Hour)
		return err
	})
	if err != nil {
		_ = s.DB.System(r.Context(), func(tx pgx.Tx) error { return s.disableEnvIdentity(r, tx, t.Org.ID, accountID) })
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, out)
}

func (s *Server) disableEnvIdentity(r *http.Request, tx pgx.Tx, tenantID, accountID string) error {
	if _, err := tx.Exec(r.Context(), `DELETE FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenantID, accountID); err != nil {
		return err
	}
	_, err := tx.Exec(r.Context(), `UPDATE users SET disabled=true, disabled_at=now() WHERE id=$1 AND kind='service'`, accountID)
	return err
}

func (s *Server) revokeEnvironmentIdentity(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	if !t.can(authz.MembersManage) {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "revoking an environment identity needs members:manage"))
		return
	}
	id := r.PathValue("id")
	var accountID string
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		accountID, err = s.EnvGuard.RevokeIdentity(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		if err := s.disableEnvIdentity(r, tx, t.Org.ID, accountID); err != nil {
			return err
		}
		return s.auditTx(r, tx, t, "environment.identity_revoke", "user:"+accountID, map[string]any{"environment": id})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	s.opsTx(w, r, authz.EnvironmentRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.EnvGuard.Get(r.Context(), tx, id)
	})
}
