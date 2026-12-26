package kubernetes

// GPU operations (CAP-AIC-001 to 003): a namespace GPU quota and model hosting. Both render a
// manifest and run as kubernetes.apply, so they get the same server dry-run plan, server-side
// apply with field manager aetherion, read-back verification and rollout wait.

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

var (
	gpuResourceRe = regexp.MustCompile(`^(nvidia\.com/gpu|amd\.com/gpu|gpu\.intel\.com/[a-z0-9_-]+)$`)
	// Model server images must be pinned by digest: what was reviewed is what runs.
	digestImageRe = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$`)
	modelRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:-]{0,200}$`)
	argRe         = regexp.MustCompile(`^[A-Za-z0-9=._/:,+-]{1,200}$`)
)

func gpuOps() []provider.OperationSpec {
	ns := provider.ParamSpec{Name: "namespace", Type: "string", Required: true}
	res := provider.ParamSpec{Name: "gpu_resource", Type: "string", Default: "nvidia.com/gpu", Description: "nvidia.com/gpu, amd.com/gpu or gpu.intel.com/<kind>"}
	return []provider.OperationSpec{
		{Name: "kubernetes.set_gpu_quota", Title: "Set a namespace's GPU quota", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
			Description: "Applies the ResourceQuota aetherion-gpu limiting the GPUs pods in the namespace may request. Pods already running keep their GPUs; new pods over the quota are refused by the API server.",
			Rollback:    "set the previous quota (facts.previous) as a new change",
			Params:      []provider.ParamSpec{ns, {Name: "gpus", Type: "int", Required: true, Description: "0-1024"}, res}},
		{Name: "kubernetes.deploy_model", Title: "Host a model on GPUs", Support: provider.SupportedWithLimits, BaseRisk: "medium", Idempotent: true, PlanExact: true,
			Description: "Applies a Deployment and a ClusterIP Service for a model server (for example vLLM or another OpenAI-compatible server) with GPU limits, a toleration for GPU node taints and a TCP readiness probe; verification waits for the rollout. The endpoint is http://<name>.<namespace>.svc:<port>.",
			Rollback:    "apply the previous objects (facts.previous) or kubernetes.delete the Deployment and Service",
			Params: []provider.ParamSpec{ns, {Name: "name", Type: "string", Required: true}, {Name: "image", Type: "string", Required: true, Description: "Pinned by digest: registry/repo@sha256:..."},
				{Name: "model", Type: "string", Required: true, Description: "Model id passed to the server and recorded as a label annotation"},
				{Name: "gpus", Type: "int", Default: 1}, res, {Name: "replicas", Type: "int", Default: 1}, {Name: "port", Type: "int", Default: 8000},
				{Name: "args", Type: "string_list", Description: "Server arguments; {model} is replaced by the model id"},
				{Name: "memory", Type: "string", Default: "16Gi"}, {Name: "wait_seconds", Type: "int", Default: 60}},
			Limitations: []string{"Images must be pinned by digest; secrets (for example a model hub token) are not injected: reference a Secret in your own manifest with kubernetes.apply instead.",
				"Rollout is verified by the readiness probe (TCP on the port), not by a test inference."}},
	}
}

// expand turns a GPU operation into the kubernetes.apply request it runs as.
// Every other operation passes through unchanged.
func expand(r provider.ChangeRequest) (provider.ChangeRequest, error) {
	if r.Operation != "kubernetes.set_gpu_quota" && r.Operation != "kubernetes.deploy_model" {
		return r, nil
	}
	p := r.Params
	ns := provider.StringParam(p, "namespace")
	if !dnsLabel.MatchString(ns) {
		return r, provider.Business("namespace is required")
	}
	gres := provider.StringParam(p, "gpu_resource")
	if gres == "" {
		gres = "nvidia.com/gpu"
	}
	if !gpuResourceRe.MatchString(gres) {
		return r, provider.Business("gpu_resource must be nvidia.com/gpu, amd.com/gpu or gpu.intel.com/<kind>")
	}
	var objs []any
	switch r.Operation {
	case "kubernetes.set_gpu_quota":
		n := provider.IntParam(p, "gpus", -1)
		if n < 0 || n > 1024 {
			return r, provider.Business("gpus must be 0-1024")
		}
		objs = append(objs, map[string]any{"apiVersion": "v1", "kind": "ResourceQuota",
			"metadata": map[string]any{"name": "aetherion-gpu", "namespace": ns, "labels": map[string]any{"app.kubernetes.io/managed-by": "aetherion"}},
			"spec":     map[string]any{"hard": map[string]any{"requests." + gres: n}}})
	case "kubernetes.deploy_model":
		name, image, model := provider.StringParam(p, "name"), provider.StringParam(p, "image"), provider.StringParam(p, "model")
		if !dnsLabel.MatchString(name) {
			return r, provider.Business("name must be a DNS label")
		}
		if !digestImageRe.MatchString(image) {
			return r, provider.Business("image must be pinned by digest (registry/repository@sha256:...)")
		}
		if !modelRe.MatchString(model) {
			return r, provider.Business("model is required (letters, digits and ._/:-)")
		}
		gpus, replicas, port := provider.IntParam(p, "gpus", 1), provider.IntParam(p, "replicas", 1), provider.IntParam(p, "port", 8000)
		if gpus < 1 || gpus > 16 || replicas < 0 || replicas > 32 || port < 1024 || port > 65535 {
			return r, provider.Business("gpus 1-16, replicas 0-32 and port 1024-65535")
		}
		mem := provider.StringParam(p, "memory")
		if mem == "" {
			mem = "16Gi"
		}
		if !regexp.MustCompile(`^[0-9]{1,5}(Mi|Gi)$`).MatchString(mem) {
			return r, provider.Business("memory must be like 16Gi or 512Mi")
		}
		var args []any
		for _, a := range provider.StringListParam(p, "args") {
			a = strings.ReplaceAll(a, "{model}", model)
			if !argRe.MatchString(a) {
				return r, provider.Business("argument %q has characters that are not allowed", a)
			}
			args = append(args, a)
		}
		labels := map[string]any{"app.kubernetes.io/name": name, "app.kubernetes.io/component": "model-server", "app.kubernetes.io/managed-by": "aetherion"}
		container := map[string]any{"name": "server", "image": image,
			"env":             []any{map[string]any{"name": "MODEL", "value": model}},
			"ports":           []any{map[string]any{"name": "http", "containerPort": port}},
			"resources":       map[string]any{"limits": map[string]any{gres: gpus, "memory": mem}, "requests": map[string]any{"memory": mem}},
			"readinessProbe":  map[string]any{"tcpSocket": map[string]any{"port": port}, "periodSeconds": 5},
			"securityContext": map[string]any{"allowPrivilegeEscalation": false, "capabilities": map[string]any{"drop": []any{"ALL"}}}}
		if len(args) > 0 {
			container["args"] = args
		}
		objs = append(objs,
			map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
				"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels, "annotations": map[string]any{"aetherion.io/model": model}},
				"spec": map[string]any{"replicas": replicas, "selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": name}},
					"template": map[string]any{"metadata": map[string]any{"labels": labels, "annotations": map[string]any{"aetherion.io/model": model}},
						"spec": map[string]any{"containers": []any{container}, "automountServiceAccountToken": false,
							"tolerations": []any{map[string]any{"key": gres, "operator": "Exists", "effect": "NoSchedule"}}}}}},
			map[string]any{"apiVersion": "v1", "kind": "Service",
				"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels},
				"spec":     map[string]any{"selector": map[string]any{"app.kubernetes.io/name": name}, "ports": []any{map[string]any{"name": "http", "port": port, "targetPort": "http"}}}})
	default:
		return r, nil
	}
	var docs []string
	for _, o := range objs {
		b, _ := json.Marshal(o)
		docs = append(docs, string(b))
	}
	out := provider.ChangeRequest{Operation: "kubernetes.apply", Params: map[string]any{"manifest": strings.Join(docs, "\n---\n"), "namespace": ns}}
	if w, ok := p["wait_seconds"]; ok {
		out.Params["wait_seconds"] = w
	}
	return out, nil
}
