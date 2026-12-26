package kubernetes

import (
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestGPUCount(t *testing.T) {
	if n := gpuCount(map[string]any{"cpu": "8", "nvidia.com/gpu": "4", "gpu.intel.com/i915": "1", "amd.com/gpu": "x"}); n != 5 {
		t.Fatalf("gpus: %d", n)
	}
	if gpuCount(map[string]any{"cpu": "2"}) != 0 {
		t.Fatal("no gpus expected")
	}
}

// Regression: expand must leave every non-GPU operation alone. It once refused
// kubernetes.apply without a namespace parameter, although manifests carry their own
// namespaces and cluster-scoped objects need none (seen in CI as "namespace is required").
func TestExpandPassesOtherOperations(t *testing.T) {
	for _, op := range []string{"kubernetes.apply", "kubernetes.scale", "kubernetes.delete", "kubernetes.restart"} {
		in := provider.ChangeRequest{Operation: op, Params: map[string]any{"manifest": "apiVersion: v1\nkind: Namespace\nmetadata: {name: x}\n"}}
		out, err := expand(in)
		if err != nil || out.Operation != op {
			t.Fatalf("%s: %v %v", op, out.Operation, err)
		}
	}
	if _, err := expand(provider.ChangeRequest{Operation: "kubernetes.set_gpu_quota", Params: map[string]any{"gpus": 1}}); err == nil {
		t.Fatal("GPU quota without a namespace must be refused")
	}
}
