package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/migration"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/pkg/provider"
)

// migTx runs fn for a tenant with perm and writes status/out, so each handler stays short.
func (s *Server) migTx(w http.ResponseWriter, r *http.Request, perm string, status int, fn func(t *tenantCtx, tx pgx.Tx) (any, error)) {
	t := s.org(w, r, perm)
	if t == nil {
		return
	}
	var out any
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = fn(t, tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, status, out)
}

func (s *Server) migrationModes(w http.ResponseWriter, r *http.Request) {
	if t := s.org(w, r, authz.MigrationRead); t == nil {
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": provider.MigrationModes})
}

func (s *Server) listMigrations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Migrations.List(r.Context(), tx, before)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createMigration(w http.ResponseWriter, r *http.Request) {
	var in migration.CreateInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		var owner *string
		if t.P.UserID != "" {
			owner = &t.P.UserID
		}
		m, err := s.Migrations.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), owner, in)
		return map[string]any{"migration": m}, err
	})
}

func (s *Server) getMigration(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		id := r.PathValue("id")
		m, err := s.Migrations.Get(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		mp, err := s.Migrations.Latest(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		waves, err := s.Migrations.Waves(r.Context(), tx, id)
		if err != nil {
			return nil, err
		}
		runs, err := s.Migrations.Runs(r.Context(), tx, id, before)
		if err != nil {
			return nil, err
		}
		approvals, err := s.Migrations.Approvals(r.Context(), tx, id)
		return map[string]any{"migration": m, "mapping": mp, "waves": orEmpty(waves), "runs": orEmpty(runs), "approvals": orEmpty(approvals)}, err
	})
}

func (s *Server) assessMigration(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		m, err := s.Migrations.Assess(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"migration": m}, err
	})
}

func (s *Server) provisionMigrationTarget(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tables []string `json:"tables"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		m, err := s.Migrations.Provision(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Tables)
		return map[string]any{"migration": m}, err
	})
}

func (s *Server) listMappings(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Migrations.Mappings(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) putMapping(w http.ResponseWriter, r *http.Request) {
	var in migration.MappingSpec
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		mp, err := s.Migrations.PutMapping(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"mapping": mp}, err
	})
}

func (s *Server) approveMapping(w http.ResponseWriter, r *http.Request) {
	v, err := strconv.Atoi(r.PathValue("version"))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "version must be a number"))
		return
	}
	s.migTx(w, r, authz.MigrationApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		mp, err := s.Migrations.ApproveMapping(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), v)
		return map[string]any{"mapping": mp}, err
	})
}

func (s *Server) createWave(w http.ResponseWriter, r *http.Request) {
	var in migration.WaveInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		wv, err := s.Migrations.CreateWave(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"wave": wv}, err
	})
}

func (s *Server) startMigrationRun(w http.ResponseWriter, r *http.Request) {
	var in migration.RunInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Migrations.StartRun(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("wid"), in, time.Now().UTC())
		return map[string]any{"run": run}, err
	})
}

func (s *Server) redriveWave(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Migrations.Redrive(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("wid"))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) getMigrationRun(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Migrations.GetRun(r.Context(), tx, r.PathValue("id"), r.PathValue("rid"))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) pauseMigrationRun(w http.ResponseWriter, r *http.Request) {
	s.setRunPaused(w, r, true)
}

func (s *Server) resumeMigrationRun(w http.ResponseWriter, r *http.Request) {
	s.setRunPaused(w, r, false)
}

func (s *Server) setRunPaused(w http.ResponseWriter, r *http.Request, pause bool) {
	s.migTx(w, r, authz.MigrationWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Migrations.SetPaused(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("rid"), pause)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) listMigrationRejects(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		out, err := s.Migrations.Rejects(r.Context(), tx, r.PathValue("id"), r.URL.Query().Get("status"), before, limit)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

type reasonBody struct {
	Reason      string `json:"reason"`
	Acknowledge bool   `json:"acknowledge_partial"`
}

func (s *Server) requestCutover(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[migration.CutoverInput](w, r)
	if !ok {
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Migrations.RequestCutover(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"approval": a}, err
	})
}

func (s *Server) migrationReadiness(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Migrations.Readiness(r.Context(), tx, t.Org.ID, r.PathValue("id"), r.URL.Query().Get("environment"))
	})
}

func (s *Server) requestDecommission(w http.ResponseWriter, r *http.Request) {
	var in reasonBody
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.Migrations.RequestDecommission(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
		return map[string]any{"approval": a}, err
	})
}

func (s *Server) decideMigrationApproval(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.Decision != "approve" && in.Decision != "reject" {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "decision must be approve or reject"))
		return
	}
	s.migTx(w, withStandIns(r), authz.MigrationApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		as, err := s.Migrations.Approvals(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		asked := ""
		for _, a := range as {
			if a.ID == r.PathValue("aid") {
				asked = a.RequestedBy
			}
		}
		roles, err := s.decides(r, tx, t, authz.MigrationApprove, asked, "migration:"+r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		a, err := s.Migrations.Decide(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), roles, r.PathValue("id"), r.PathValue("aid"), in.Decision == "approve", in.Note)
		return map[string]any{"approval": a}, err
	})
}

func (s *Server) migrationRollbackPlan(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Migrations.Rollback(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"plan": p}, err
	})
}

func (s *Server) rollbackMigration(w http.ResponseWriter, r *http.Request) {
	var in reasonBody
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.migTx(w, r, authz.MigrationWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Migrations.StartRollback(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason, in.Acknowledge)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) migrationReport(w http.ResponseWriter, r *http.Request) {
	s.migTx(w, r, authz.MigrationRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Migrations.Report(r.Context(), tx, r.PathValue("id"))
	})
}
