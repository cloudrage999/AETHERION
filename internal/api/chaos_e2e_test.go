package api_test

// End-to-end test of fault-injection experiments (CAP-NEX-029) against a real Docker engine: a
// small HTTP service in a container is paused, killed and cut off its network by approved,
// bounded experiments; probes run throughout, a tolerant experiment runs to its end, a strict one
// aborts itself, and every fault is reverted and the service recovers. A container that did not
// opt in, production, self-approval and a failing steady state are all refused.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestFaultExperiments(t *testing.T) {
	dock := os.Getenv("AETHER_TEST_DOCKER_HOST")
	if dock == "" {
		t.Skip("SKIPPED: needs AETHER_TEST_DOCKER_HOST (a local Docker engine)")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	name, other := fmt.Sprintf("aeth-chaos-%d", port), fmt.Sprintf("aeth-chaos-no-%d", port)
	srv := `mkdir -p /tmp/www && echo ok > /tmp/www/index.html && exec httpd -f -p 8080 -h /tmp/www`
	img := "rancher/mirrored-library-busybox:1.36.1" // busybox with httpd (alpine's busybox has none)
	for _, c := range [][]string{
		{"run", "-d", "--name", name, "--label", "io.aetherion.chaos=allowed", "-p", fmt.Sprintf("127.0.0.1:%d:8080", port), img, "sh", "-c", srv},
		{"run", "-d", "--name", other, "alpine:3.20", "sleep", "600"},
	} {
		if out, err := exec.Command("docker", c...).CombinedOutput(); err != nil {
			t.Fatalf("docker %v: %v %s", c, err, out)
		}
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name, other).Run() })
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	up := func() bool {
		c := &http.Client{Timeout: time.Second}
		r, err := c.Get(url)
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 200
	}
	for i := 0; i < 100 && !up(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !up() {
		t.Fatal("the test service did not start")
	}

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "ada@example.test", "display_name": "Ada", "role": "approver", "password": "ada-long-password"}, 201)
	atok := e.login("ada@example.test", "ada-long-password")
	e.do("POST", o+"/members", tok, map[string]any{"email": "val@example.test", "display_name": "Val", "role": "viewer", "password": "val-long-password"}, 201)
	vtok := e.login("val@example.test", "val-long-password")
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "lab-engine", "provider": "docker",
		"config": map[string]any{"host": dock, "allow_local_socket": true}}, 201)["connection"])["id"].(string)
	base := map[string]any{"connection_id": conn, "environment": "staging", "probe": map[string]any{"url": url, "body_contains": "ok"}, "interval_ms": 300}
	exp := func(extra map[string]any) map[string]any {
		return merge(base, extra)
	}
	e.do("POST", o+"/fault-experiments", tok, exp(map[string]any{"name": "prod", "environment": "production", "fault": map[string]any{"kind": "pause", "target": name}, "duration_s": 3}), 400)
	e.do("POST", o+"/fault-experiments", tok, exp(map[string]any{"name": "long", "fault": map[string]any{"kind": "pause", "target": name}, "duration_s": 3600}), 400)
	e.do("POST", o+"/fault-experiments", tok, exp(map[string]any{"name": "bad", "fault": map[string]any{"kind": "rm -rf", "target": name}, "duration_s": 3}), 400)

	run := func(extra map[string]any) map[string]any {
		x := m(e.do("POST", o+"/fault-experiments", tok, exp(extra), 201)["experiment"])
		if x["status"] != "pending_approval" {
			t.Fatalf("not waiting for approval: %s", toJSON(x))
		}
		id := x["id"].(string)
		e.do("POST", o+"/fault-experiments/"+id+"/approve", tok, map[string]any{}, 403)  // the requester
		e.do("POST", o+"/fault-experiments/"+id+"/approve", vtok, map[string]any{}, 403) // a viewer
		e.do("POST", o+"/fault-experiments/"+id+"/approve", atok, map[string]any{"comment": "lab window"}, 200)
		var cur map[string]any
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			e.drive(func() bool { return true })
			cur = m(e.do("GET", o+"/fault-experiments/"+id, tok, nil, 200)["experiment"])
			if cur["status"] != "running" {
				return cur
			}
		}
		t.Fatalf("experiment did not finish: %s", toJSON(cur))
		return nil
	}
	res := func(x map[string]any) map[string]any {
		r, ok := x["result"].(map[string]any)
		if !ok {
			t.Fatalf("no result: %s", toJSON(x))
		}
		return r
	}

	// Tolerant: the pause lasts its 3 s, the probe fails during it, the service recovers.
	x := run(map[string]any{"name": "pause-tolerant", "hypothesis": "clients see errors only while paused", "fault": map[string]any{"kind": "pause", "target": name},
		"duration_s": 3, "abort_after_failures": 100})
	r := res(x)
	if x["status"] != "completed" || r["aborted"] != false || r["reverted"] != true || r["recovered"] != true || r["failed_during_fault"].(float64) < 2 || r["fault_ms"].(float64) < 3000 || x["evidence_id"] == nil {
		t.Fatalf("tolerant pause: %s", toJSON(x))
	}
	t.Logf("pause: %v failed probes over %vms, recovered in %vms", r["failed_during_fault"], r["fault_ms"], r["recovery_ms"])
	if !up() {
		t.Fatal("the service is down after the experiment")
	}

	// Strict: a 60 s kill aborts itself after two failed probes and the container is started again.
	x = run(map[string]any{"name": "kill-strict", "fault": map[string]any{"kind": "stop", "target": name}, "duration_s": 60, "abort_after_failures": 2, "recovery_timeout_s": 30})
	r = res(x)
	if x["status"] != "aborted" || r["aborted"] != true || !strings.Contains(r["abort_reason"].(string), "2 times in a row") || r["fault_ms"].(float64) > 15000 || r["recovered"] != true {
		t.Fatalf("strict kill: %s", toJSON(x))
	}
	t.Logf("kill: aborted after %vms, recovered in %vms", r["fault_ms"], r["recovery_ms"])

	// Network: detach from the default bridge, reattach.
	x = run(map[string]any{"name": "net", "fault": map[string]any{"kind": "disconnect", "target": name, "network": "bridge"}, "duration_s": 2, "abort_after_failures": 100})
	if r = res(x); x["status"] != "completed" || r["failed_during_fault"].(float64) < 1 || r["recovered"] != true {
		t.Fatalf("disconnect: %s", toJSON(x))
	}
	if !up() {
		t.Fatal("the service is down after the network experiment")
	}

	// Refusals at run time: a target that did not opt in, and a steady state that fails.
	x = run(map[string]any{"name": "no-opt-in", "fault": map[string]any{"kind": "pause", "target": other}, "duration_s": 2})
	if x["status"] != "failed" || !strings.Contains(*strPtr(x["error"]), "opted in") {
		t.Fatalf("no opt-in: %s", toJSON(x))
	}
	if out, _ := exec.Command("docker", "inspect", "-f", "{{.State.Paused}}", other).Output(); strings.TrimSpace(string(out)) != "false" {
		t.Fatal("a container that did not opt in was paused")
	}
	x = run(map[string]any{"name": "unsteady", "probe": map[string]any{"url": url + "missing", "body_contains": "never"}, "fault": map[string]any{"kind": "pause", "target": name}, "duration_s": 2})
	if r = res(x); x["status"] != "aborted" || r["injected"] != false || !strings.Contains(r["abort_reason"].(string), "steady state") {
		t.Fatalf("unsteady: %s", toJSON(x))
	}

	// Rejection.
	rej := m(e.do("POST", o+"/fault-experiments", tok, exp(map[string]any{"name": "rejected", "fault": map[string]any{"kind": "pause", "target": name}, "duration_s": 2}), 201)["experiment"])
	if d := m(e.do("POST", o+"/fault-experiments/"+rej["id"].(string)+"/reject", atok, map[string]any{"comment": "not today"}, 200)["experiment"]); d["status"] != "rejected" {
		t.Fatalf("reject: %s", toJSON(d))
	}
	if n := len(e.do("GET", o+"/fault-experiments", tok, nil, 200)["items"].([]any)); n != 6 {
		t.Fatalf("list: %d", n)
	}
}

func strPtr(v any) *string {
	s, _ := v.(string)
	return &s
}
