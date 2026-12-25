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
			if strings.HasPrefix(n, "norunner-") { // the runner gave up: completed, no ChaosResult
				c.MergePatch(ctx, path, map[string]any{"status": map[string]any{"engineStatus": "completed"}})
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
	t.Cleanup(func() {
		if t.Failed() && live {
			dumpNamespace(t, c, ns)
		}
		c.Delete(context.Background(), "/api/v1/namespaces/"+ns)
	})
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
		// The runner and the experiment pod need the rights of Litmus's documented pod-delete RBAC.
		// The built-in "admin" ClusterRole is not enough: it does not cover litmuschaos.io, so the
		// experiment could never write its ChaosResult (an empty verdict).
		all := []any{"create", "delete", "get", "list", "patch", "update", "deletecollection", "watch"}
		rule := func(group string, verbs []any, res ...any) map[string]any {
			return map[string]any{"apiGroups": []any{group}, "resources": res, "verbs": verbs}
		}
		if _, err := c.Create(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/roles", map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
			"metadata": map[string]any{"name": "pod-delete-sa"}, "rules": []any{
				rule("", all, "pods", "events", "configmaps", "services", "pods/log", "pods/exec"),
				rule("apps", []any{"get", "list", "watch"}, "deployments", "statefulsets", "replicasets", "daemonsets"),
				rule("batch", all, "jobs"),
				rule("litmuschaos.io", all, "chaosengines", "chaosexperiments", "chaosresults"),
			}}, false); err != nil {
			t.Fatalf("pod-delete role: %v", err)
		}
		if _, err := c.Create(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/rolebindings", map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
			"metadata": map[string]any{"name": "litmus-runner"}, "roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-delete-sa"},
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "litmus-runner", "namespace": ns}}}, false); err != nil {
			t.Fatalf("pod-delete role binding: %v", err)
		}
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
		completedGrace = time.Second
		start := time.Now()
		providertest.Cycle(t, p, conn, "litmus.run_experiment", run("norunner-1", "web"), provider.VerifyFailed)
		if time.Since(start) > time.Minute {
			t.Fatal("a completed engine without a verdict waited the whole wait")
		}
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

// dumpNamespace logs what a failed live run left behind, before the namespace is deleted: the
// ChaosEngine and ChaosResult objects, the namespace's events and the logs of every pod (the
// chaos runner and the experiment job among them).
func dumpNamespace(t *testing.T, c *kubeapi.Client, ns string) {
	ctx := context.Background()
	for _, path := range []string{kubeapi.Path(gv, ns, "chaosengines", ""), kubeapi.Path(gv, ns, "chaosresults", ""), "/api/v1/namespaces/" + ns + "/events", "/apis/batch/v1/namespaces/" + ns + "/jobs"} {
		items, err := c.List(ctx, path)
		b, _ := json.MarshalIndent(items, "", "  ")
		t.Logf("== %s (err %v)\n%s", path, err, b)
	}
	pods, _ := c.List(ctx, "/api/v1/namespaces/"+ns+"/pods")
	for _, p := range pods {
		name, _ := p["metadata"].(map[string]any)["name"].(string)
		st, _ := json.Marshal(p["status"])
		t.Logf("== pod %s status %s", name, st)
		logs, err := c.Do(ctx, "GET", "/api/v1/namespaces/"+ns+"/pods/"+name+"/log?tailLines=200", nil, "")
		t.Logf("== logs %s (err %v)\n%s", name, err, logs)
	}
}
