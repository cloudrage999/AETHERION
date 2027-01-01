package api

import (
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/delivery"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/preview"
)

// Delivery API (CAP-DEL-*, CAP-PRJ-002/003, CAP-DEV-017).

func (s *Server) listPipelines(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Delivery.Pipelines(r.Context(), tx, r.URL.Query().Get("service_id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createPipeline(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.PipelineInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Delivery.CreatePipeline(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"pipeline": p}, err
	})
}

func (s *Server) getPipeline(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Delivery.GetPipeline(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"pipeline": p}, err
	})
}

func (s *Server) pipelineHistory(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Delivery.PipelineHistory(r.Context(), tx, r.PathValue("id"), httpx.QueryInt(r, "limit", 30, 1, 200))
	})
}

func (s *Server) listPipelineRuns(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Delivery.Runs(r.Context(), tx, delivery.RunFilter{Before: before, PipelineID: r.PathValue("id"), Status: r.URL.Query().Get("status"), CommitSHA: r.URL.Query().Get("commit"), Limit: httpx.QueryInt(r, "limit", 50, 1, 500)})
		return map[string]any{"items": out}, err
	})
}

func (s *Server) recordPipelineRun(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.RunInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Delivery.RecordRun(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), "api", in)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) getPipelineRun(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Delivery.GetRun(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"run": run}, err
	})
}

func (s *Server) linkRunArtifact(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		ArtifactID string `json:"artifact_id"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		run, err := s.Delivery.LinkArtifact(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.ArtifactID)
		return map[string]any{"run": run}, err
	})
}

func (s *Server) addTestReport(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, delivery.MaxReportBytes+1))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "could not read report: %v", err))
		return
	}
	q := r.URL.Query()
	s.opsTx(w, r, authz.DeliveryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rep, err := s.Delivery.AddTestReport(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), q.Get("name"), q.Get("tool"), raw)
		return map[string]any{"report": rep}, err
	})
}

// pipelineWebhook receives GitHub workflow_run and GitLab pipeline events. It is not
// authenticated by a session or token; the pipeline's own webhook secret must sign the body
// (GitHub) or match the token header (GitLab).
func (s *Server) pipelineWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 5<<20))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "could not read body"))
		return
	}
	tenant, cell, p, err := s.Delivery.PipelineTenant(r.Context(), r.PathValue("id"))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(404, "not_found", "not found"))
		return
	}
	kind := r.PathValue("provider")
	want := map[string]string{"github": "github_actions", "gitlab": "gitlab_ci"}[kind]
	if want == "" || p.Provider != want {
		httpx.Fail(w, r, httpx.Errorf(400, "bad_request", "this pipeline does not accept %s webhooks", kind))
		return
	}
	secret, err := s.Delivery.WebhookSecret(r.Context(), tenant, p)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var in *delivery.RunInput
	switch kind {
	case "github":
		if !delivery.VerifyGitHubSignature(secret, body, r.Header.Get("X-Hub-Signature-256")) {
			httpx.Fail(w, r, httpx.Errorf(401, "unauthorized", "invalid signature"))
			return
		}
		if r.Header.Get("X-GitHub-Event") == "pull_request" {
			s.previewHook(w, r, tenant, cell, p.ID, preview.FromGitHubPullRequest, body)
			return
		}
		if ev := r.Header.Get("X-GitHub-Event"); ev != "workflow_run" {
			w.WriteHeader(http.StatusNoContent) // ping and other events are acknowledged and ignored
			return
		}
		in, err = delivery.FromGitHubWorkflowRun(body)
	case "gitlab":
		if !delivery.VerifyGitLabToken(secret, r.Header.Get("X-Gitlab-Token")) {
			httpx.Fail(w, r, httpx.Errorf(401, "unauthorized", "invalid token"))
			return
		}
		if r.Header.Get("X-Gitlab-Event") == "Merge Request Hook" {
			s.previewHook(w, r, tenant, cell, p.ID, preview.FromGitLabMergeRequest, body)
			return
		}
		in, err = delivery.FromGitLabPipeline(body)
	}
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "bad_request", "%s", err.Error()))
		return
	}
	var run *delivery.Run
	if err := s.DB.InTenant(r.Context(), tenant, func(tx pgx.Tx) error {
		var e error
		run, e = s.Delivery.RecordRun(r.Context(), tx, tenant, cell, "webhook:"+kind, p.ID, kind, *in)
		return e
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"run_id": run.ID, "status": run.Status})
}

func (s *Server) listReleases(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Delivery.Releases(r.Context(), tx, r.URL.Query().Get("service_id"), before, httpx.QueryInt(r, "limit", 50, 1, 200))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) createRelease(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.ReleaseInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rel, err := s.Delivery.CreateRelease(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"release": rel}, err
	})
}

func (s *Server) getRelease(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rel, err := s.Delivery.GetRelease(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"release": rel}, err
	})
}

func (s *Server) approveRelease(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rel, err := s.Delivery.ApproveRelease(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"release": rel}, err
	})
}

func (s *Server) getPromotionPath(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if _, err := s.Ops.GetService(r.Context(), tx, r.PathValue("id")); err != nil {
			return nil, err
		}
		p, err := s.Delivery.GetPath(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"path": p}, err
	})
}

func (s *Server) putPromotionPath(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.PromotionPath](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		p, err := s.Delivery.PutPath(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"path": p}, err
	})
}

func (s *Server) serviceContext(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Delivery.Context(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) listDeployments(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Delivery.Deployments(r.Context(), tx, r.URL.Query().Get("service_id"), r.URL.Query().Get("stage"), before, httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) previewGates(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		rel, err := s.Delivery.GetRelease(r.Context(), tx, r.URL.Query().Get("release_id"))
		if err != nil {
			return nil, err
		}
		g, err := s.Delivery.Gates(r.Context(), tx, t.Org.ID, rel, r.URL.Query().Get("stage"))
		return map[string]any{"gates": g}, err
	})
}

func (s *Server) createDeployment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.DeployInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryDeploy, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Delivery.Deploy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"deployment": d}, err
	})
}

func (s *Server) getDeployment(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Delivery.GetDeployment(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"deployment": d}, err
	})
}

func (s *Server) advanceDeployment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.AdvanceInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryDeploy, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Delivery.Advance(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"deployment": d}, err
	})
}

func (s *Server) rollbackDeployment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryDeploy, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.Delivery.Rollback(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason)
		return map[string]any{"deployment": d}, err
	})
}

func (s *Server) lineage(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Delivery.LineageFor(r.Context(), tx, r.URL.Query().Get("commit"), r.URL.Query().Get("artifact"))
	})
}

func (s *Server) artifactReproducibility(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.SupplyChainRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Delivery.ReproducibilityFor(r.Context(), tx, t.Org.ID, r.PathValue("id"))
	})
}

func (s *Server) pipelineTemplate(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.TemplateInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		path, content, err := delivery.Template(in)
		return map[string]any{"path": path, "content": content}, err
	})
}

// ---- external deployment verification (CAP-DEL-012) ----

func (s *Server) verifyDeployment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.VerifyInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryDeploy, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		v, err := s.Delivery.Verify(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return map[string]any{"verification": v}, err
	})
}

func (s *Server) listVerifications(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		v, err := s.Delivery.Verifications(r.Context(), tx, r.PathValue("id"), before)
		return map[string]any{"items": v}, err
	})
}

func (s *Server) getVerification(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		v, err := s.Delivery.GetVerification(r.Context(), tx, r.PathValue("vid"))
		if err == nil && v.DeploymentID != r.PathValue("id") {
			v, err = nil, db.ErrNotFound
		}
		return map[string]any{"verification": v}, err
	})
}

// ---- product delivery workflow (CAP-RPF-010, CAP-S2P-013, CAP-S2P-015) ----

func (s *Server) listStageTargets(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Delivery.StageTargets(r.Context(), tx, r.PathValue("id"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) putStageTarget(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[delivery.StageTargetInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.DeliveryApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		st, err := s.Delivery.PutStageTarget(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("stage"), in)
		return map[string]any{"target": st}, err
	})
}

func (s *Server) deleteStageTarget(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryApprove, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		err := s.Delivery.DeleteStageTarget(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("stage"))
		return map[string]any{"deleted": err == nil}, err
	})
}

func (s *Server) productDelivery(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.DeliveryRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Delivery.Delivery(r.Context(), tx, t.Org.ID, r.PathValue("id"))
	})
}
