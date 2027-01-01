package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/product"
)

// ---- idea to architecture (CAP-S2P-001..004) ----

func (s *Server) listIdeas(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Products.Ideas(r.Context(), tx, before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createIdea(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[product.IdeaInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ProjectWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.CreateIdea(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getIdea(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.GetIdea(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) ideaQuestions(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.Discover(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) answerIdea(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[map[string]any](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ProjectWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.Answer(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
	})
}

func (s *Server) ideaRequirements(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Products.Requirements(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) addIdeaRequirement(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[product.RequirementInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ProjectWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.AddRequirement(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
	})
}

func (s *Server) createIdeaSpec(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.CreateSpec(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) listIdeaSpecs(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Products.Specs(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) approveIdeaSpec(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.ApproveSpec(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("sid"))
	})
}

func (s *Server) ideaProposals(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.Propose(r.Context(), tx, r.PathValue("id"))
	})
}

// acceptIdeaProposal creates the operations service, so it also needs ops:configure.
func (s *Server) acceptIdeaProposal(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if !t.can(authz.OpsConfigure) {
			return nil, httpx.Errorf(403, "forbidden", "accepting an architecture creates the operations service and needs %s", authz.OpsConfigure)
		}
		return s.Products.Accept(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"), r.PathValue("key"))
	})
}

// provisionIdeaEnvironment installs an environment for an accepted product (CAP-S2P-009).
func (s *Server) provisionIdeaEnvironment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[product.ProvisionInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.EnvironmentWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if in.ReleaseInput != "" && !t.can(authz.DeliveryApprove) {
			return nil, httpx.Errorf(403, "forbidden", "binding a delivery stage needs %s", authz.DeliveryApprove)
		}
		return s.Products.Provision(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"), in, logx.RequestID(r.Context()))
	})
}

func (s *Server) provisionIdeaWorkspace(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[product.WorkspaceInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DevPortalWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		ws, err := s.Products.ProvisionWorkspace(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in, logx.RequestID(r.Context()))
		return map[string]any{"workspace": ws}, err
	})
}

func (s *Server) scalingGuidance(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.OpsRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		g, err := s.Products.ScalingGuidance(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"guidance": g}, err
	})
}

// setupIdeaData creates the product's tables and API contract (CAP-S2P-008). Creating
// tables on a database is a migration, so it also needs migration:write.
func (s *Server) setupIdeaData(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[product.DataModelInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ProjectWrite, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if !in.DryRun && !t.can(authz.MigrationWrite) {
			return nil, httpx.Errorf(403, "forbidden", "creating tables needs %s", authz.MigrationWrite)
		}
		return s.Products.SetupData(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), logx.RequestID(r.Context()), in)
	})
}

func (s *Server) listIdeaData(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		ms, err := s.Products.DataModels(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"data_models": ms}, err
	})
}

func (s *Server) getIdeaData(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Products.DataModel(r.Context(), tx, r.PathValue("id"), r.PathValue("mid"))
	})
}

// getIdeaDataOpenAPI returns the generated API contract as a document of its own.
func (s *Server) getIdeaDataOpenAPI(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ProjectRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		m, err := s.Products.DataModel(r.Context(), tx, r.PathValue("id"), r.PathValue("mid"))
		if err != nil {
			return nil, err
		}
		return m.OpenAPI, nil
	})
}
