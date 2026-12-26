package kubernetes

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

const busyboxDigest = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"

// TestLiveGPUHosting sets a namespace GPU quota, hosts a "model server" with a GPU limit and
// reads GPU capacity and allocation back through discovery (CAP-AIC-001 to 003), on a real API
// server. No GPU exists here: the node advertises nvidia.com/gpu as an extended resource
// (the documented way device plugins advertise them) and the server is busybox httpd, so this
// proves the Kubernetes mechanics, not GPU compute. With AETHER_TEST_K8S_PODS_RUN (the kind job)
// the pod really schedules and becomes ready; otherwise the pod is bound to a node no kubelet
// owns and only the rollout check is expected to fail.
func TestLiveGPUHosting(t *testing.T) {
	ns := "aeth-gpu-" + time.Now().UTC().Format("150405")
	conn := liveConn(t, map[string]any{"namespaces": []any{ns}, "allow_cluster_scoped": true})
	pods := os.Getenv("AETHER_TEST_K8S_PODS_RUN") != ""
	p := New()
	p.PollInterval = 500 * time.Millisecond
	ctx := context.Background()
	kc, err := kubeapi.New(conn, "gpu-test")
	if err != nil {
		t.Fatal(err)
	}
	kc.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}}, false)
	t.Cleanup(func() { kc.Delete(context.Background(), "/api/v1/namespaces/"+ns) })

	// A node with 2 GPUs: a real node in the kind job (its status is patched the way a device
	// plugin advertises capacity), otherwise a Node object no kubelet owns.
	node := "aeth-gpu-node-" + time.Now().UTC().Format("150405")
	if pods {
		nodes, _ := kc.List(ctx, "/api/v1/nodes")
		node = kubeapi.Str(nodes[0], "metadata", "name")
	} else {
		kc.Create(ctx, "/api/v1/nodes", map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": node, "labels": map[string]any{"nvidia.com/gpu.product": "NVIDIA-L4", "nvidia.com/gpu.memory": "23034"}}}, false)
		t.Cleanup(func() { kc.Delete(context.Background(), "/api/v1/nodes/"+node) })
	}
	if _, err := kc.Do(ctx, "PATCH", "/api/v1/nodes/"+node+"/status", map[string]any{"status": map[string]any{"capacity": map[string]any{"nvidia.com/gpu": "2"}, "allocatable": map[string]any{"nvidia.com/gpu": "2"}}}, "application/merge-patch+json"); err != nil {
		t.Fatalf("advertise GPUs: %v", err)
	}
	if !pods {
		kc.MergePatch(ctx, "/api/v1/nodes/"+node, map[string]any{"metadata": map[string]any{"labels": map[string]any{"nvidia.com/gpu.product": "NVIDIA-L4"}}})
	}

	cycle := func(op string, params map[string]any) (*provider.Plan, *provider.VerifyResult) {
		t.Helper()
		r := provider.ChangeRequest{Operation: op, Params: params}
		pl, err := p.Plan(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s plan: %v", op, err)
		}
		if _, err := p.Apply(ctx, conn, r); err != nil {
			t.Fatalf("%s apply: %v", op, err)
		}
		vr, err := p.Verify(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s verify: %v", op, err)
		}
		return pl, vr
	}
	// Refusals: an unpinned image, an unknown GPU resource, a namespace outside the connection.
	for _, bad := range []provider.ChangeRequest{
		{Operation: "kubernetes.deploy_model", Params: map[string]any{"namespace": ns, "name": "m", "image": "busybox:1.36", "model": "x"}},
		{Operation: "kubernetes.set_gpu_quota", Params: map[string]any{"namespace": ns, "gpus": 1, "gpu_resource": "example.com/tpu"}},
		{Operation: "kubernetes.set_gpu_quota", Params: map[string]any{"namespace": "kube-system", "gpus": 1}},
	} {
		if _, err := p.Plan(ctx, conn, bad); err == nil {
			t.Fatalf("%s %v must be refused", bad.Operation, bad.Params)
		}
	}

	if _, vr := cycle("kubernetes.set_gpu_quota", map[string]any{"namespace": ns, "gpus": 1}); vr.Outcome != provider.Verified {
		t.Fatalf("quota: %+v", vr)
	}
	q, _ := kc.Get(ctx, "/api/v1/namespaces/"+ns+"/resourcequotas/aetherion-gpu")
	if kubeapi.Str(q, "spec", "hard", "requests.nvidia.com/gpu") != "1" {
		t.Fatalf("quota object: %v", q["spec"])
	}

	model := map[string]any{"namespace": ns, "name": "llm", "image": busyboxDigest, "model": "meta-llama/Llama-3.1-8B-Instruct",
		"gpus": 1, "memory": "64Mi", "args": []any{"httpd", "-f", "-p", "8000"}, "wait_seconds": 20}
	pl, vr := cycle("kubernetes.deploy_model", model)
	if len(pl.Changes) != 2 || !strings.Contains(pl.TargetRef, "llm") {
		t.Fatalf("model plan: %+v", pl.Changes)
	}
	d, _ := kc.Get(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments/llm")
	ctr := kubeapi.Field(d, "spec", "template", "spec", "containers").([]any)[0].(map[string]any)
	if kubeapi.Str(ctr, "resources", "limits", "nvidia.com/gpu") != "1" || kubeapi.Str(d, "metadata", "annotations", "aetherion.io/model") != "meta-llama/Llama-3.1-8B-Instruct" {
		t.Fatalf("deployment: %v", ctr["resources"])
	}
	if pods {
		if vr.Outcome != provider.Verified {
			t.Fatalf("model rollout: %+v", vr)
		}
	} else {
		for _, c := range vr.Checks {
			if !c.Passed && !strings.Contains(c.Name, "rolled out") {
				t.Fatalf("only the rollout may fail without a kubelet: %+v", c)
			}
		}
		// Stand in for the scheduler: bind the model server's pod to the GPU node through the
		// binding subresource, as kube-scheduler does (the real scheduler skips a node with no kubelet).
		var podName string
		for i := 0; i < 40 && podName == ""; i++ {
			list, _ := kc.List(ctx, "/api/v1/namespaces/"+ns+"/pods?labelSelector=app.kubernetes.io%2Fname%3Dllm")
			if len(list) > 0 {
				podName = kubeapi.Str(list[0], "metadata", "name")
			} else {
				time.Sleep(250 * time.Millisecond)
			}
		}
		if podName == "" {
			t.Fatal("the Deployment created no pod")
		}
		if _, err := kc.Create(ctx, "/api/v1/namespaces/"+ns+"/pods/"+podName+"/binding", map[string]any{"apiVersion": "v1", "kind": "Binding",
			"metadata": map[string]any{"name": podName}, "target": map[string]any{"apiVersion": "v1", "kind": "Node", "name": node}}, false); err != nil {
			t.Fatalf("bind: %v", err)
		}
	}
	// The quota now counts the GPU in use; a second GPU pod in the namespace is refused.
	_, err = kc.Create(ctx, "/api/v1/namespaces/"+ns+"/pods", map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "over-quota"},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "s", "image": busyboxDigest, "resources": map[string]any{"limits": map[string]any{"nvidia.com/gpu": 1}}}}}}, false)
	if err == nil || !strings.Contains(err.Error(), "exceeded quota") {
		t.Fatalf("a pod over the GPU quota was accepted: %v", err)
	}

	obs, err := p.Discover(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range obs.Entities {
		if e.Type == "k8s.node" && e.Name == node {
			found = true
			if e.Attrs["gpus"] != 2 || e.ObservedState["gpus_allocatable"] != 2 || e.ObservedState["gpus_allocated"] != 1 || e.ObservedState["gpus_free"] != 1 {
				t.Fatalf("gpu node: %v %v", e.Attrs, e.ObservedState)
			}
			if !pods && e.Attrs["gpu_model"] != "NVIDIA-L4" {
				t.Fatalf("gpu model: %v", e.Attrs)
			}
		}
	}
	if !found {
		t.Fatal("gpu node not discovered")
	}
	hosted := false
	for _, e := range obs.Entities {
		if e.Type == "k8s.deployment" && e.Name == "llm" {
			hosted = e.Attrs["model"] == "meta-llama/Llama-3.1-8B-Instruct" && e.Attrs["model_endpoint"] == "http://llm."+ns+".svc:8000" && e.Attrs["gpus_per_replica"] == 1
			if !hosted {
				t.Fatalf("model server attributes: %v", e.Attrs)
			}
		}
	}
	if !hosted {
		t.Fatal("model server not discovered")
	}
	if pods { // leave the real node as it was
		kc.Do(ctx, "PATCH", "/api/v1/nodes/"+node+"/status", map[string]any{"status": map[string]any{"capacity": map[string]any{"nvidia.com/gpu": nil}, "allocatable": map[string]any{"nvidia.com/gpu": nil}}}, "application/merge-patch+json")
	}
}
