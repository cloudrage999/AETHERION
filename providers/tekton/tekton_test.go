package tekton

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	bad := []provider.ChangeRequest{
		{Operation: "tekton.run_pipeline", Params: map[string]any{"namespace": "ci", "name": "r"}},
		{Operation: "tekton.run_pipeline", Params: map[string]any{"namespace": "ci", "name": "r", "pipeline": "p", "params": map[string]any{"n": 3}}},
		{Operation: "tekton.run_pipeline", Params: map[string]any{"namespace": "ci", "name": "r", "pipeline": "p", "workspaces": map[string]any{"src": "hostPath:/etc"}}},
		{Operation: "tekton.run_pipeline", Params: map[string]any{"namespace": "other", "name": "r", "pipeline": "p"}},
	}
	for _, r := range bad {
		if _, err := parse(r, &kubeapi.Config{Namespaces: []string{"ci"}}); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
}

// simulate plays Tekton's controller when pods cannot run: each new run gets one TaskRun; runs
// whose "mode" parameter is fail fail, slow ones keep running until cancelled, others succeed.
func simulate(ctx context.Context, c *kubeapi.Client, ns string) {
	cnd := func(s, reason string) map[string]any {
		return map[string]any{"conditions": []any{map[string]any{"type": "Succeeded", "status": s, "reason": reason, "message": "simulated"}}}
	}
	for ctx.Err() == nil {
		runs, _ := c.List(ctx, kubeapi.Path(gv, ns, "pipelineruns", ""))
		for _, r := range runs {
			n := kubeapi.Str(r, "metadata", "name")
			if finished(r) {
				continue
			}
			mode := "ok"
			for _, pp := range anyList(kubeapi.Field(r, "spec", "params")) {
				m, _ := pp.(map[string]any)
				if m["name"] == "mode" {
					mode, _ = m["value"].(string)
				}
			}
			path := kubeapi.Path(gv, ns, "pipelineruns", n)
			if kubeapi.Str(r, "spec", "status") == "Cancelled" {
				c.MergePatch(ctx, path+"/status", map[string]any{"status": cnd("False", "Cancelled")})
				continue
			}
			if mode == "slow" {
				c.MergePatch(ctx, path+"/status", map[string]any{"status": cnd("Unknown", "Running")})
				continue
			}
			tr := n + "-build"
			trStatus, runStatus, reason := "True", "True", "Succeeded"
			if mode == "fail" {
				trStatus, runStatus, reason = "False", "False", "Failed"
			}
			c.Create(ctx, kubeapi.Path(gv, ns, "taskruns", ""), map[string]any{"apiVersion": gv, "kind": "TaskRun", "metadata": map[string]any{"name": tr, "namespace": ns},
				"spec": map[string]any{"taskRef": map[string]any{"name": "echo"}}}, false)
			trSt := cnd(trStatus, reason)
			trSt["podName"] = tr + "-pod"
			c.MergePatch(ctx, kubeapi.Path(gv, ns, "taskruns", tr)+"/status", map[string]any{"status": trSt})
			st := cnd(runStatus, reason)
			st["childReferences"] = []any{map[string]any{"apiVersion": gv, "kind": "TaskRun", "name": tr, "pipelineTaskName": "build"}}
			st["startTime"], st["completionTime"] = time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)
			c.MergePatch(ctx, path+"/status", map[string]any{"status": st})
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// TestLiveTekton drives the provider against Tekton's CRDs on a real API server with a real
// Task and Pipeline (a busybox step whose "mode" parameter succeeds, fails or sleeps). Without
// AETHER_TEST_TEKTON_LIVE the controller is simulated; with it (CI kind job) real Tekton runs
// the step in a pod.
func TestLiveTekton(t *testing.T) {
	p := New()
	p.Poll = 300 * time.Millisecond
	providertest.Describe(t, p)
	srv := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh k3s")
	providertest.Env(t, "AETHER_TEST_TEKTON_CRDS", "scripts/test-targets.sh tekton-crds")
	tok, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	ca, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	conn := provider.Connection{ID: "tk", Secret: string(tok), Config: map[string]any{"server": srv, "ca_cert": string(ca), "wait_seconds": 600}}
	live := os.Getenv("AETHER_TEST_TEKTON_LIVE") != ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := kubeapi.New(conn, "tekton-test")
	if err != nil {
		t.Fatal(err)
	}
	ns := fmt.Sprintf("aeth-tk-%d", time.Now().UnixNano()%1e6)
	if _, err := c.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}}, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Delete(context.Background(), "/api/v1/namespaces/"+ns) })
	script := "case \"$(params.mode)\" in fail) echo failing; exit 1;; slow) sleep 600;; esac; echo built $(params.revision)"
	if _, err := c.Create(ctx, kubeapi.Path(gv, ns, "tasks", ""), map[string]any{"apiVersion": gv, "kind": "Task", "metadata": map[string]any{"name": "echo"},
		"spec": map[string]any{"params": []any{map[string]any{"name": "mode"}, map[string]any{"name": "revision"}},
			"steps": []any{map[string]any{"name": "run", "image": "docker.io/library/busybox:1.36", "script": "#!/bin/sh\n" + script}}}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Create(ctx, kubeapi.Path(gv, ns, "pipelines", ""), map[string]any{"apiVersion": gv, "kind": "Pipeline", "metadata": map[string]any{"name": "build"},
		"spec": map[string]any{"params": []any{map[string]any{"name": "revision", "type": "string"}, map[string]any{"name": "mode", "type": "string", "default": "ok"}},
			"workspaces": []any{map[string]any{"name": "scratch", "optional": true}},
			"tasks": []any{map[string]any{"name": "build", "taskRef": map[string]any{"name": "echo"},
				"params": []any{map[string]any{"name": "mode", "value": "$(params.mode)"}, map[string]any{"name": "revision", "value": "$(params.revision)"}}}}}}, false); err != nil {
		t.Fatal(err)
	}
	if !live {
		go simulate(ctx, c, ns)
	}
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	run := func(name, mode string) map[string]any {
		return map[string]any{"namespace": ns, "name": name, "pipeline": "build", "params": map[string]any{"revision": "abc123", "mode": mode}, "workspaces": map[string]any{"scratch": "emptyDir"}, "timeout_minutes": 15}
	}
	providertest.Refused(t, p, conn, "tekton.run_pipeline", map[string]any{"namespace": ns, "name": "r0", "pipeline": "build"})                                                      // revision missing
	providertest.Refused(t, p, conn, "tekton.run_pipeline", map[string]any{"namespace": ns, "name": "r0", "pipeline": "build", "params": map[string]any{"revision": "a", "x": "y"}}) // unknown param
	providertest.Refused(t, p, conn, "tekton.run_pipeline", map[string]any{"namespace": ns, "name": "r0", "pipeline": "missing", "params": map[string]any{"revision": "a"}})

	pl, _ := providertest.Cycle(t, p, conn, "tekton.run_pipeline", run("ok-1", "ok"), provider.Verified)
	if pl.Facts["tasks"] != 1 {
		t.Fatalf("plan: %+v", pl.Facts)
	}
	if pl := providertest.Plan(t, p, conn, "tekton.run_pipeline", run("ok-1", "ok")); !pl.Noop {
		t.Fatal("started run is not a noop")
	}
	_, vr := providertest.Cycle(t, p, conn, "tekton.run_pipeline", run("fail-1", "fail"), provider.VerifyFailed)
	if !strings.Contains(fmt.Sprint(vr.Checks), "build") {
		t.Fatalf("failed task run not named: %+v", vr.Checks)
	}

	// A slow run: deleting it is refused while it runs; cancelling it is verified.
	r := provider.ChangeRequest{Operation: "tekton.run_pipeline", Params: run("slow-1", "slow")}
	if _, err := p.Apply(ctx, conn, r); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	providertest.Refused(t, p, conn, "tekton.delete_run", map[string]any{"namespace": ns, "name": "slow-1"})
	providertest.Cycle(t, p, conn, "tekton.cancel_run", map[string]any{"namespace": ns, "name": "slow-1"}, provider.Verified)

	obs, n := providertest.Discover(t, p, conn)
	if n["tekton.pipeline"] < 1 || n["tekton.task"] < 1 || n["tekton.pipeline_run"] < 3 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "tekton.pipeline_run" && e.Name == "ok-1" && (e.ObservedState["succeeded"] != "True" || e.Attrs["pipeline"] != "build") {
			t.Fatalf("run entity %+v", e)
		}
	}
	providertest.Cycle(t, p, conn, "tekton.delete_run", map[string]any{"namespace": ns, "name": "fail-1"}, provider.Verified)
}
