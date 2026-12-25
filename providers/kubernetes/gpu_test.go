package kubernetes

import "testing"

func TestGPUCount(t *testing.T) {
	if n := gpuCount(map[string]any{"cpu": "8", "nvidia.com/gpu": "4", "gpu.intel.com/i915": "1", "amd.com/gpu": "x"}); n != 5 {
		t.Fatalf("gpus: %d", n)
	}
	if gpuCount(map[string]any{"cpu": "2"}) != 0 {
		t.Fatal("no gpus expected")
	}
}
