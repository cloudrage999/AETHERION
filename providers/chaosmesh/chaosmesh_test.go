package chaosmesh

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// simulate plays Chaos Mesh's controller when pods cannot run: every new experiment is marked
// Selected and AllInjected. Deletion needs no help (the simulator adds no finalizers).
func simulate(ctx context.Context, c *kubeapi.Client, ns string) {
	for ctx.Err() == nil {
		for _, plural := range []string{"podchaos", "networkchaos"} {
			items, _ := c.List(ctx, kubeapi.Path(gv, ns, plural, ""))
			for _, it := range items {
				if cond(it, "AllInjected") {
					continue
				}
				c.MergePatch(ctx, kubeapi.Path(gv, ns, plural, kubeapi.Str(it, "metadata", "name")), map[string]any{"status": map[string]any{
					"conditions": []any{map[string]any{"type": "Selected", "status": "True"}, map[string]any{"type": "AllInjected", "status": "True"}, map[string]any{"type": "AllRecovered", "status": "False"}},
					"experiment": map[string]any{"desiredPhase": "Run"}}})
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestLiveChaosMesh injects each fault kind into an opted-in Deployment through Chaos Mesh's
// CRDs on a real API server and reverts it; a Deployment without the opt-in label is refused.
// Without AETHER_TEST_CHAOSMESH_LIVE the controller is simulated and the Deployment has no
// replicas (pods cannot start here); with it (CI kind job) real Chaos Mesh kills and fails real
// pods of a one-replica Deployment and recovery waits for it to be available again.
func TestLiveChaosMesh(t *testing.T) {
	p := New()
	p.Poll = 300 * time.Millisecond
	p.MaxFault = time.Minute
	providertest.Describe(t, p)
	srv := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh k3s")
	providertest.Env(t, "AETHER_TEST_CHAOS_CRDS", "scripts/test-targets.sh chaos-crds")
	tok, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	ca, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	conn := provider.Connection{ID: "cm", Secret: string(tok), Config: map[string]any{"server": srv, "ca_cert": string(ca)}}
	live := os.Getenv("AETHER_TEST_CHAOSMESH_LIVE") != ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := kubeapi.New(conn, "chaosmesh-test")
	if err != nil {
		t.Fatal(err)
	}
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	ns, peer := "aeth-cm-"+sfx, "aeth-cm-peer-"+sfx
	for _, n := range []string{ns, peer} {
		n := n
		c.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": n}}, false)
		t.Cleanup(func() { c.Delete(context.Background(), "/api/v1/namespaces/"+n) })
	}
	replicas := 0
	if live {
		replicas = 1
	}
	mkDep := func(name string, optIn bool) {
		labels := map[string]any{"app": name}
		if optIn {
			labels[provider.FaultOptInLabel] = "allowed"
		}
		if _, err := c.Create(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": map[string]any{"name": name, "labels": labels},
			"spec": map[string]any{"replicas": replicas, "selector": map[string]any{"matchLabels": map[string]any{"app": name}},
				"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}},
					"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "docker.io/library/busybox:1.36", "command": []any{"sleep", "3600"}}}}}}}, false); err != nil {
			t.Fatal(err)
		}
	}
	mkDep("web", true)
	mkDep("other", false)
	// A disconnect needs pods in the peer namespace to partition from.
	if _, err := p.InjectFault(ctx, conn, provider.Fault{Kind: "disconnect", Target: ns + ".web", Network: peer}); err == nil {
		t.Fatal("a disconnect from an empty namespace was accepted")
	}
	podSpec := map[string]any{"containers": []any{map[string]any{"name": "peer", "image": "docker.io/library/busybox:1.36", "command": []any{"sleep", "3600"}}}}
	if !live {
		podSpec["nodeName"] = "aeth-simulated-node" // no kubelet owns it, so the simulated status stays
	}
	if _, err := c.Create(ctx, "/api/v1/namespaces/"+peer+"/pods", map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "peer"}, "spec": podSpec}, false); err != nil {
		t.Fatal(err)
	}
	if !live { // no pod starts in the simulated cluster: report the peer running
		if _, err := c.MergePatch(ctx, "/api/v1/namespaces/"+peer+"/pods/peer/status", map[string]any{"status": map[string]any{"phase": "Running"}}); err != nil {
			t.Fatal(err)
		}
	}
	if !live {
		go simulate(ctx, c, ns)
	} else {
		time.Sleep(20 * time.Second) // let the real pod start
	}
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := p.InjectFault(ctx, conn, provider.Fault{Kind: "stop", Target: ns + ".other"}); err == nil {
		t.Fatal("a deployment without the opt-in label was faulted")
	}
	if _, err := p.InjectFault(ctx, conn, provider.Fault{Kind: "stop", Target: "web"}); err == nil {
		t.Fatal("a target without a namespace was accepted")
	}
	limited := provider.Connection{ID: "cm", Secret: conn.Secret, Config: map[string]any{"server": srv, "ca_cert": string(ca), "namespaces": []any{peer}}}
	if _, err := p.InjectFault(ctx, limited, provider.Fault{Kind: "stop", Target: ns + ".web"}); err == nil {
		t.Fatal("a namespace outside the allowlist was faulted")
	}
	for _, f := range []provider.Fault{{Kind: "stop", Target: ns + ".web"}, {Kind: "pause", Target: ns + ".web"}, {Kind: "disconnect", Target: ns + ".web", Network: peer}} {
		revert, err := p.InjectFault(ctx, conn, f)
		if err != nil {
			t.Fatalf("%s: %v", f.Kind, err)
		}
		_, n := providertest.Discover(t, p, conn)
		if n["chaosmesh.experiment"] < 1 {
			t.Fatalf("%s: injected experiment not discovered: %v", f.Kind, n)
		}
		if err := revert(ctx); err != nil {
			t.Fatalf("%s revert: %v", f.Kind, err)
		}
		for _, pl := range []string{"podchaos", "networkchaos"} {
			if left, _ := c.List(ctx, kubeapi.Path(gv, ns, pl, "")); len(left) != 0 {
				t.Fatalf("%s: experiments left after revert: %d %s", f.Kind, len(left), pl)
			}
		}
	}
	// An experiment someone else started is stopped through the change pipeline.
	if _, err := c.Create(ctx, kubeapi.Path(gv, ns, "podchaos", ""), map[string]any{"apiVersion": gv, "kind": "PodChaos", "metadata": map[string]any{"name": "theirs"},
		"spec": map[string]any{"action": "pod-failure", "mode": "one", "duration": "30s", "selector": map[string]any{"namespaces": []any{ns}, "labelSelectors": map[string]any{"app": "web"}}}}, false); err != nil {
		t.Fatal(err)
	}
	pl, _ := providertest.Cycle(t, p, conn, "chaosmesh.stop_experiment", map[string]any{"namespace": ns, "kind": "podchaos", "name": "theirs"}, provider.Verified)
	if pl.Facts["exists"] != true {
		t.Fatalf("plan %+v", pl.Facts)
	}
	if pl := providertest.Plan(t, p, conn, "chaosmesh.stop_experiment", map[string]any{"namespace": ns, "kind": "podchaos", "name": "theirs"}); !pl.Noop {
		t.Fatal("stopped experiment is not a noop")
	}
	providertest.Refused(t, p, conn, "chaosmesh.stop_experiment", map[string]any{"namespace": ns, "kind": "pods", "name": "theirs"})
}
