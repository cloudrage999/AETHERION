package litmus

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// simulate plays Litmus's chaos-operator and runner when pods cannot run: an active engine
// gets a ChaosResult with verdict Pass (Fail for engines named fail-*); engines named slow-*
// keep running until stopped. It writes only fields the real operator writes.
func simulate(ctx context.Context, c *kubeapi.Client, ns string) {
	for ctx.Err() == nil {
		engines, _ := c.List(ctx, kubeapi.Path(gv, ns, "chaosengines", ""))
		for _, e := range engines {
			n := kubeapi.Str(e, "metadata", "name")
			path := kubeapi.Path(gv, ns, "chaosengines", n)
			if kubeapi.Str(e, "spec", "engineState") == "stop" {
				c.MergePatch(ctx, path, map[string]any{"status": map[string]any{"engineStatus": "stopped"}})
				continue
			}
			if st := kubeapi.Str(e, "status", "engineStatus"); st != "" && st != "initialized" {
				continue
			}
			if strings.HasPrefix(n, "slow-") {
				c.MergePatch(ctx, path, map[string]any{"status": map[string]any{"engineStatus": "initialized"}})
				continue
			}
			verdict := "Pass"
			if strings.HasPrefix(n, "fail-") {
				verdict = "Fail"
			}
			c.Create(ctx, kubeapi.Path(gv, ns, "chaosresults", ""), map[string]any{"apiVersion": gv, "kind": "ChaosResult",
				"metadata": map[string]any{"name": n + "-pod-delete"}, "spec": map[string]any{"engine": n, "experiment": "pod-delete"},
				"status": map[string]any{"experimentStatus": map[string]any{"phase": "Completed", "verdict": verdict}}}, false)
			c.MergePatch(ctx, kubeapi.Path(gv, ns, "chaosresults", n+"-pod-delete"), map[string]any{"status": map[string]any{"experimentStatus": map[string]any{"phase": "Completed", "verdict": verdict}}})
			c.MergePatch(ctx, path, map[string]any{"status": map[string]any{"engineStatus": "completed"}})
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestLiveLitmus runs Litmus's real pod-delete ChaosExperiment definition (from chaos-charts
// 3.12) through a ChaosEngine against an opted-in Deployment, on Litmus's CRDs on a real API
// server. Without AETHER_TEST_LITMUS_LIVE the operator is simulated; with it (CI kind job) the
// real chaos-operator deletes a real pod and records the verdict.
func TestLiveLitmus(t *testing.T) {
	p := New()
	p.Poll = 300 * time.Millisecond
	providertest.Describe(t, p)
	srv := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh k3s")
	fault := providertest.Env(t, "AETHER_TEST_LITMUS_POD_DELETE", "scripts/test-targets.sh chaos-crds")
	tok, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	ca, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	conn := provider.Connection{ID: "lm", Secret: string(tok), Config: map[string]any{"server": srv, "ca_cert": string(ca), "wait_seconds": 300}}
	live := os.Getenv("AETHER_TEST_LITMUS_LIVE") != ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := kubeapi.New(conn, "litmus-test")
	if err != nil {
		t.Fatal(err)
	}
	ns := fmt.Sprintf("aeth-lm-%d", time.Now().UnixNano()%1e6)
	c.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}}, false)
	t.Cleanup(func() { c.Delete(context.Background(), "/api/v1/namespaces/"+ns) })
	raw, err := os.ReadFile(fault)
	if err != nil {
		t.Fatal(err)
	}
	js, err := yaml.YAMLToJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	var exp map[string]any
	json.Unmarshal(js, &exp)
	if _, err := c.Create(ctx, kubeapi.Path(gv, ns, "chaosexperiments", ""), exp, false); err != nil {
		t.Fatalf("pod-delete experiment: %v", err)
	}
	c.Create(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts", map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "litmus-runner"}}, false)
	if live {
		// The runner needs rights on pods and Litmus resources in this namespace.
		c.Create(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/rolebindings", map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
			"metadata": map[string]any{"name": "litmus-runner"}, "roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "litmus-runner", "namespace": ns}}}, false)
	}
	replicas := 0
	if live {
		replicas = 2
	}
	for _, d := range []struct {
		name string
		opt  bool
	}{{"web", true}, {"other", false}} {
		labels := map[string]any{"app": d.name}
		if d.opt {
			labels[provider.FaultOptInLabel] = "allowed"
		}
		c.Create(ctx, "/apis/apps/v1/namespaces/"+ns+"/deployments", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": d.name, "labels": labels},
			"spec": map[string]any{"replicas": replicas, "selector": map[string]any{"matchLabels": map[string]any{"app": d.name}},
				"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": d.name}},
					"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "docker.io/library/busybox:1.36", "command": []any{"sleep", "3600"}}}}}}}, false)
	}
	if !live {
		go simulate(ctx, c, ns)
	}
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	run := func(name, dep string) map[string]any {
		return map[string]any{"namespace": ns, "name": name, "experiment": "pod-delete", "deployment": dep, "service_account": "litmus-runner", "duration_s": 20}
	}
	providertest.Refused(t, p, conn, "litmus.run_experiment", run("e0", "other"))                                                                                                                  // not opted in
	providertest.Refused(t, p, conn, "litmus.run_experiment", map[string]any{"namespace": ns, "name": "e0", "experiment": "pod-cpu-hog", "deployment": "web", "service_account": "litmus-runner"}) // not installed
	providertest.Refused(t, p, conn, "litmus.run_experiment", map[string]any{"namespace": ns, "name": "e0", "experiment": "pod-delete", "deployment": "web", "service_account": "nobody"})

	pl, _ := providertest.Cycle(t, p, conn, "litmus.run_experiment", run("web-delete", "web"), provider.Verified)
	if pl.Facts["target"] != ns+"/app=web" || len(pl.Warnings) != 1 {
		t.Fatalf("plan %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "litmus.run_experiment", run("web-delete", "web")); !pl.Noop {
		t.Fatal("started engine is not a noop")
	}
	if !live {
		providertest.Cycle(t, p, conn, "litmus.run_experiment", run("fail-1", "web"), provider.VerifyFailed)
		if _, err := p.Apply(ctx, conn, provider.ChangeRequest{Operation: "litmus.run_experiment", Params: run("slow-1", "web")}); err != nil {
			t.Fatal(err)
		}
		providertest.Cycle(t, p, conn, "litmus.stop_engine", map[string]any{"namespace": ns, "name": "slow-1"}, provider.Verified)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["litmus.experiment"] != 1 || n["litmus.engine"] < 1 || n["litmus.result"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "litmus.result" && e.Name == "web-delete-pod-delete" && e.ObservedState["verdict"] != "Pass" {
			t.Fatalf("result %+v", e)
		}
	}
}
