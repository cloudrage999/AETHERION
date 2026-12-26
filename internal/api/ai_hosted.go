package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// hostedEndpointInput publishes a model server hosted on Kubernetes (kubernetes.deploy_model,
// discovered as a k8s.deployment with a model) as an AI gateway endpoint (CAP-AIC-004).
type hostedEndpointInput struct {
	EntityID          string `json:"entity_id"`
	Name              string `json:"name"`
	Provider          string `json:"provider"` // vllm (default), openai_compatible or ollama
	GPUModel          string `json:"gpu_model"`
	MaxClassification string `json:"max_classification"`
}

func (s *Server) createHostedAIEndpoint(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[hostedEndpointInput](w, r)
	if !ok {
		return
	}
	if !ids.Valid(in.EntityID) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "entity_id is required"))
		return
	}
	s.opsTx(w, r, authz.AIManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		e, err := inventory.Get(r.Context(), tx, in.EntityID)
		if err != nil {
			return nil, err
		}
		base, _ := e.Attrs["model_endpoint"].(string)
		if e.Type != "k8s.deployment" || base == "" {
			return nil, httpx.Errorf(400, "invalid", "entity %s is not a discovered model server (a Deployment from kubernetes.deploy_model, labelled app.kubernetes.io/component=model-server)", e.Name)
		}
		if e.LifecycleState == "deleted" {
			return nil, httpx.Errorf(409, "conflict", "the model server was deleted")
		}
		prov := in.Provider
		if prov == "" {
			prov = "vllm"
		}
		if prov != "vllm" && prov != "openai_compatible" && prov != "ollama" {
			return nil, httpx.Errorf(400, "invalid", "provider must be vllm, openai_compatible or ollama for a hosted model")
		}
		name := in.Name
		if name == "" {
			name = e.Name
		}
		gpus := 0
		fmt.Sscan(fmt.Sprint(e.Attrs["gpus_per_replica"]), &gpus)
		gpuModel := strings.TrimSpace(in.GPUModel)
		if gpuModel == "" && gpus > 0 && e.ConnectionID != nil {
			// The model of the cluster's GPU nodes, when they all report the same one.
			nodes, _, err := inventory.List(r.Context(), tx, inventory.Filter{Type: "k8s.node", ConnectionID: *e.ConnectionID, Limit: 500})
			if err != nil {
				return nil, err
			}
			seen := map[string]bool{}
			for _, n := range nodes {
				if m, _ := n.Attrs["gpu_model"].(string); m != "" {
					seen[m] = true
				}
			}
			if len(seen) == 1 {
				for m := range seen {
					gpuModel = m
				}
			}
		}
		ein := ai.EndpointInput{Name: name, Provider: prov, BaseURL: base, DeploymentKind: "customer_hosted", Region: e.Location.Region, MaxClassification: in.MaxClassification}
		if gpus > 0 && gpuModel != "" {
			ein.DeploymentKind, ein.GPUModel, ein.GPUCount = "dedicated_gpu", gpuModel, gpus
		}
		return s.AI.CreateEndpoint(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), ein)
	})
}
