package api_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// TestHostedModelEndpoint publishes a model server hosted on Kubernetes as an AI gateway
// endpoint (CAP-AIC-004) on a real API server (k3s): a GPU node (nvidia.com/gpu advertised as an
// extended resource, no real GPU) and a model-server Deployment as kubernetes.deploy_model
// renders it are discovered, and the endpoint is created from the discovered workload as a
// dedicated_gpu endpoint with the node's GPU model. No inference runs: the pod does not start here.
func TestHostedModelEndpoint(t *testing.T) {
	srv := os.Getenv("AETHER_TEST_K8S_SERVER")
	if srv == "" {
		t.Skip("AETHER_TEST_K8S_SERVER not set (scripts/test-targets.sh k3s)")
	}
	tokb, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	cab, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	kc, err := kubeapi.New(provider.Connection{Secret: string(tokb), Config: map[string]any{"server": srv, "ca_cert": string(cab)}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	ns, node := "models-"+sfx, "aeth-gpu-"+sfx
	kc.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}}, false)
	kc.Create(ctx, "/api/v1/nodes", map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": node, "labels": map[string]any{"nvidia.com/gpu.product": "NVIDIA-H100-80GB-HBM3"}}}, false)
	t.Cleanup(func() {
		kc.Delete(context.Background(), "/api/v1/namespaces/"+ns)
		kc.Delete(context.Background(), "/api/v1/nodes/"+node)
	})
	kc.Do(ctx, "PATCH", "/api/v1/nodes/"+node+"/status", map[string]any{"status": map[string]any{"capacity": map[string]any{"nvidia.com/gpu": "8"}, "allocatable": map[string]any{"nvidia.com/gpu": "8"}}}, "application/merge-patch+json")
	labels := map[string]any{"app.kubernetes.io/name": "llama", "app.kubernetes.io/component": "model-server", "app.kubernetes.io/managed-by": "aetherion"}
	if _, err := kc.Create(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "llama", "labels": labels, "annotations": map[string]any{"aetherion.io/model": "meta-llama/Llama-3.1-70B-Instruct"}},
		"spec": map[string]any{"replicas": 1, "selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "llama"}},
			"template": map[string]any{"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "server", "image": "docker.io/vllm/vllm-openai@sha256:" + fmt.Sprintf("%064d", 0),
					"ports": []any{map[string]any{"name": "http", "containerPort": 8000}}, "resources": map[string]any{"limits": map[string]any{"nvidia.com/gpu": 4}}}}}}}}, false); err != nil {
		t.Fatal(err)
	}

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "k3s", "value": string(tokb)}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "gpu-cluster", "provider": "kubernetes", "secret_ref": ref,
		"config": map[string]any{"server": srv, "ca_cert": string(cab), "namespaces": []any{ns}, "allow_cluster_scoped": true}}, 201)["connection"])["id"].(string)
	before := lastAuditSeq(e, tok)
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	e.drive(func() bool { return lastAuditSeqAction(e, tok, "discovery.completed") > before })

	items := e.do("GET", o+"/entities?type=k8s.deployment&connection_id="+conn, tok, nil, 200)["items"].([]any)
	var dep map[string]any
	for _, it := range items {
		if m(it)["name"] == "llama" {
			dep = m(it)
		}
	}
	if dep == nil || m(dep["attrs"])["model_endpoint"] != "http://llama."+ns+".svc:8000" {
		t.Fatalf("model server not discovered: %v", dep)
	}
	nodes := e.do("GET", o+"/entities?type=k8s.node&q="+node, tok, nil, 200)["items"].([]any)
	if len(nodes) != 1 || m(m(nodes[0])["attrs"])["gpu_model"] != "NVIDIA-H100-80GB-HBM3" {
		t.Fatalf("gpu node: %v", nodes)
	}

	// A plain Deployment is not a model server; private URLs need the explicit opt-in.
	e.do("POST", o+"/ai/endpoints/from-workload", tok, map[string]any{"entity_id": m(nodes[0])["id"]}, 400)
	e.do("POST", o+"/ai/endpoints/from-workload", tok, map[string]any{"entity_id": dep["id"]}, 400)
	ai.AllowPrivateURLs = true
	defer func() { ai.AllowPrivateURLs = false }()
	ep := e.do("POST", o+"/ai/endpoints/from-workload", tok, map[string]any{"entity_id": dep["id"], "name": "llama-70b"}, 201)
	if ep["deployment_kind"] != "dedicated_gpu" || ep["gpu_model"] != "NVIDIA-H100-80GB-HBM3" || ep["gpu_count"] != float64(4) ||
		ep["provider"] != "vllm" || ep["base_url"] != "http://llama."+ns+".svc:8000" || ep["max_classification"] != "restricted" {
		t.Fatalf("endpoint: %v", ep)
	}
}
