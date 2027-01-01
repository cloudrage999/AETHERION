package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/secretmig"
	"github.com/aetherion/aetherion/internal/workflow"
)

// Secret migration by re-issuance (CAP-MIG-030).

func (s *Server) listSecretMigrations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.SecretMigrations.List(r.Context(), tx, before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createSecretMigration(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[secretmig.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.MigrationWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.SecretMigrations.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getSecretMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.SecretMigrations.Get(r.Context(), tx, r.PathValue("id"))
	})
}

// runSecretMigration changes live credentials, so it needs an organization admin.
func (s *Server) runSecretMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OrgAdmin, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.SecretMigrations.Run(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

// reissueCredential gives a secret.reissue job the new credential staged in the target store.
func (s *Server) reissueCredential(w http.ResponseWriter, r *http.Request, job *workflow.Job) {
	if job.Kind != "secret.reissue" {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "only re-issue jobs receive a new credential"))
		return
	}
	ref, err := s.SecretMigrations.StagedRef(r.Context(), job.TenantID, job.ID, job.Input)
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(424, "credential_unavailable", "no staged credential for this job"))
		return
	}
	secret, err := s.Secrets.Resolve(r.Context(), job.TenantID, ref)
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(424, "credential_unavailable", "%v", err))
		return
	}
	_ = s.DB.InTenant(r.Context(), job.TenantID, func(tx pgx.Tx) error {
		_, err := audit.Append(r.Context(), tx, job.TenantID, job.CellID, audit.Entry{Actor: "worker:" + workerID(r), ActorKind: "worker",
			Action: "credential.issued", Target: "job:" + job.ID, Outcome: "success", Payload: map[string]any{"job_kind": job.Kind, "role": "reissue", "ref": ref}})
		return err
	})
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]any{"secret": secret})
}
