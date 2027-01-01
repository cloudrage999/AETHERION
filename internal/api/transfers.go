package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/transfer"
)

// ---- server-to-server transfers (CAP-TRF-001..004) ----

func (s *Server) listTransfers(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Transfers.List(r.Context(), tx, r.URL.Query().Get("status"), before, httpx.QueryInt(r, "limit", 50, 1, 500))
		if err != nil {
			return nil, err
		}
		used, err := s.Transfers.UsedToday(r.Context(), tx)
		return map[string]any{"items": out, "bytes_last_24h": used}, err
	})
}

func (s *Server) startTransfer(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[transfer.Input](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getTransfer(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.Get(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) cancelTransfer(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.Cancel(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) getTransferSettings(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.GetSettings(r.Context(), tx)
	})
}

func (s *Server) putTransferSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[transfer.Settings](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.PutSettings(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

// ---- tree migrations: file and object storage (CAP-MIG-022) ----

func (s *Server) listTreeMigrations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Transfers.ListTrees(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createTreeMigration(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[transfer.TreeInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.CreateTree(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getTreeMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.GetTree(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) treeMigrationFiles(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if _, err := s.Transfers.GetTree(r.Context(), tx, r.PathValue("id")); err != nil {
			return nil, err
		}
		out, err := s.Transfers.TreeFiles(r.Context(), tx, r.PathValue("id"), r.URL.Query().Get("state"), r.URL.Query().Get("after"), httpx.QueryInt(r, "limit", 500, 1, 5000))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) syncTreeMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.StartTreeSync(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) verifyTreeMigration(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.TransferWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.StartTreeVerify(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) cutoverTreeMigration(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Reason      string `json:"reason"`
		Environment string `json:"environment"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.TransferWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Transfers.RequestTreeCutover(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason, in.Environment)
	})
}

func (s *Server) decideTreeCutover(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Approve bool   `json:"approve"`
		Note    string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, withStandIns(r), authz.MigrationApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		m, err := s.Transfers.GetTree(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		roles, err := s.decides(r, tx, t, authz.MigrationApprove, deref(m.CutoverRequestedBy), "tree_migration:"+m.ID)
		if err != nil {
			return nil, err
		}
		return s.Transfers.DecideTreeCutover(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), roles, r.PathValue("id"), in.Approve, in.Note)
	})
}

// ---- artifact repository (CAP-MIG-026) and source-control (CAP-MIG-025) migrations ----

// repoMigration loads a repository migration of the route's kind; other kinds are not found.
func (s *Server) repoMigration(r *http.Request, tx pgx.Tx, kind string) error {
	m, err := s.Transfers.GetRegistry(r.Context(), tx, r.PathValue("id"))
	if err != nil {
		return err
	}
	if m.Kind != kind {
		return &transfer.Error{Code: 404, Msg: "migration not found"}
	}
	return nil
}

func (s *Server) listRepoMigrations(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		before, ok := beforeID(w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			out, err := s.Transfers.ListRegistries(r.Context(), tx, kind, before)
			return map[string]any{"items": out}, err
		})
	}
}

func (s *Server) createRepoMigration(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[transfer.RegistryInput](w, r)
		if !ok {
			return
		}
		in.Kind = kind
		s.opsTx(w, r, authz.TransferWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			return s.Transfers.CreateRegistry(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		})
	}
}

func (s *Server) getRepoMigration(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.opsTx(w, r, authz.TransferRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			if err := s.repoMigration(r, tx, kind); err != nil {
				return nil, err
			}
			return s.Transfers.GetRegistry(r.Context(), tx, r.PathValue("id"))
		})
	}
}

func (s *Server) passRepoMigration(kind string, verify bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.opsTx(w, r, authz.TransferWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			if err := s.repoMigration(r, tx, kind); err != nil {
				return nil, err
			}
			if verify {
				return s.Transfers.StartRegistryVerify(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
			}
			return s.Transfers.StartRegistrySync(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		})
	}
}

func (s *Server) cutoverRepoMigration(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Reason      string `json:"reason"`
			Environment string `json:"environment"`
		}](w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.TransferWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			if err := s.repoMigration(r, tx, kind); err != nil {
				return nil, err
			}
			return s.Transfers.RequestRegistryCutover(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason, in.Environment)
		})
	}
}

func (s *Server) decideRepoMigration(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[struct {
			Approve bool   `json:"approve"`
			Note    string `json:"note"`
		}](w, r)
		if !ok {
			return
		}
		s.opsTx(w, withStandIns(r), authz.MigrationApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			if err := s.repoMigration(r, tx, kind); err != nil {
				return nil, err
			}
			m, err := s.Transfers.GetRegistry(r.Context(), tx, r.PathValue("id"))
			if err != nil {
				return nil, err
			}
			roles, err := s.decides(r, tx, t, authz.MigrationApprove, deref(m.CutoverRequestedBy), "registry_migration:"+m.ID)
			if err != nil {
				return nil, err
			}
			return s.Transfers.DecideRegistryCutover(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), roles, r.PathValue("id"), in.Approve, in.Note)
		})
	}
}
