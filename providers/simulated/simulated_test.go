package simulated

import (
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestSharedStateAcrossWorkers applies a change in one provider instance (one worker process)
// and verifies it from another, as the change engine does when two workers split the jobs.
// With AETHER_SIMULATED_STATE_DIR both read the same simulated cluster.
func TestSharedStateAcrossWorkers(t *testing.T) {
	t.Setenv("AETHER_SIMULATED_STATE_DIR", t.TempDir())
	w1, w2 := New(), New()
	cn := provider.Connection{ID: "01a2af9e-7f79-7ac9-8a89-a0363cf47ad2"}
	r := provider.ChangeRequest{Operation: "simulated.scale_deployment", Params: map[string]any{"deployment": "search", "replicas": 3}}
	if _, err := w1.Apply(t.Context(), cn, r); err != nil {
		t.Fatal(err)
	}
	v, err := w2.Verify(t.Context(), cn, r)
	if err != nil || v.Outcome != provider.Verified {
		t.Fatalf("second worker verify: %+v %v", v, err)
	}
	r.Params["fail_verification"] = true
	r.Params["replicas"] = 4
	w2.Apply(t.Context(), cn, r)
	if v, _ := w1.Verify(t.Context(), cn, r); v.Outcome != provider.VerifyFailed {
		t.Fatal("drift written by one worker was not seen by the other")
	}

	t.Setenv("AETHER_SIMULATED_STATE_DIR", "")
	solo := New()
	r.Params = map[string]any{"deployment": "search", "replicas": 2}
	solo.Apply(t.Context(), cn, r)
	if v, _ := solo.Verify(t.Context(), cn, r); v.Outcome != provider.Verified {
		t.Fatal("in-process state broken")
	}
}
