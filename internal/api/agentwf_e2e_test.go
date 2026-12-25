package api_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestAgentWorkflows runs controlled multi-agent workflows in the Docker sandbox
// (CAP-AIF-012): a researcher's output handed to a writer as untrusted input, each agent held
// to its own egress rules, a human approval gate the starter cannot pass, a failing step that
// stops the workflow, and the kill switch stopping it at the next step.
func TestAgentWorkflows(t *testing.T) {
	host := os.Getenv("AETHER_TEST_DOCKER_HOST")
	gate := os.Getenv("AETHER_TEST_WS_FORWARDER_IMAGE")
	if host == "" || gate == "" {
		t.Skip("AETHER_TEST_DOCKER_HOST and AETHER_TEST_WS_FORWARDER_IMAGE not set (scripts/test-targets.sh workspaces)")
	}
	svcImage := os.Getenv("AETHER_TEST_HTTPD_IMAGE")
	if svcImage == "" {
		svcImage = "rancher/mirrored-library-busybox:1.36.1"
	}
	docker := func(args ...string) { _ = exec.Command("docker", args...).Run() }
	up := "aeth-agent-wf-uplink"
	docker("rm", "-f", "agent-wf-docs")
	docker("network", "rm", up)
	docker("network", "create", up)
	t.Cleanup(func() { docker("rm", "-f", "agent-wf-docs"); docker("network", "rm", up) })
	docker("run", "-d", "--name", "agent-wf-docs", "--network", up, "--network-alias", "docs.allowed.test", svcImage, "sh", "-c",
		"mkdir /w && echo hello-from-docs > /w/index.html && exec httpd -f -p 8080 -h /w")

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	a := o + "/ai"
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-wf@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-wf@example.test", "long-enough-password")
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "agent-host", "provider": "docker", "config": map[string]any{"host": host, "allow_local_socket": true}}, 201)["connection"].(map[string]any)["id"].(string)
	e.do("PUT", a+"/agent-sandbox", tok, map[string]any{"connection_id": conn, "gate_image": gate, "uplink_network": up, "image_prefixes": []string{"alpine:"},
		"max_cpus": 1, "max_memory_mb": 256, "max_timeout_s": 120}, 200)
	agent := func(name string, egress []string) string {
		return e.do("POST", a+"/agents", tok, map[string]any{"name": name, "purpose": name, "role": "viewer", "scopes": []string{"read"}, "egress": egress, "ttl_days": 1}, 201)["id"].(string)
	}
	researcher := agent("researcher", []string{"*.allowed.test"})
	writer := agent("writer", []string{"api.example.com"})
	sh := func(script string) map[string]any {
		return map[string]any{"image": "alpine:3.20", "command": []string{"sh", "-c", script}, "timeout_s": 60}
	}
	research := sh(`echo "FINDING: $(wget -q -T 5 -O- http://docs.allowed.test:8080/)"`)
	write := sh(`echo "SUMMARY of $(printf '%s' "$AETH_INPUT" | grep FINDING)"; o=$(wget -q -T 5 -O- http://docs.allowed.test:8080/ 2>&1); echo "writer-egress: $o rc=$?" | tr '\n' ' '`)
	wf := func(body map[string]any, want int) map[string]any {
		return e.do("POST", a+"/agent-workflows", tok, body, want)
	}
	wf(map[string]any{"name": "bad", "steps": []any{map[string]any{"agent_id": researcher, "run": sh("true"), "use_input": true}}}, 400) // no previous output
	wf(map[string]any{"name": "bad", "steps": []any{map[string]any{"agent_id": writer, "run": map[string]any{"image": "alpine:3.20", "egress": []string{"docs.allowed.test"}}}}}, 403)

	get := func(id string) map[string]any { return e.do("GET", a+"/agent-workflows/"+id, tok, nil, 200) }
	waitStatus := func(id string, want ...string) map[string]any {
		var w map[string]any
		e.driveFor(2*time.Minute, func() bool {
			w = get(id)
			for _, s := range want {
				if w["status"] == s {
					return true
				}
			}
			return false
		})
		return w
	}
	w := wf(map[string]any{"name": "brief", "steps": []any{
		map[string]any{"name": "research", "agent_id": researcher, "run": research},
		map[string]any{"name": "write", "agent_id": writer, "run": write, "approval": true, "use_input": true},
	}}, 202)
	id := w["id"].(string)
	w = waitStatus(id, "awaiting_approval", "failed")
	if w["status"] != "awaiting_approval" || w["current"].(float64) != 1 || len(w["runs"].([]any)) != 1 {
		t.Fatalf("after research: %v", w)
	}
	e.do("POST", a+"/agent-workflows/"+id+"/decide", tok, map[string]any{"approve": true}, 403) // the starter cannot approve
	e.do("POST", a+"/agent-workflows/"+id+"/decide", appr, map[string]any{"approve": true, "comment": "go"}, 200)
	w = waitStatus(id, "succeeded", "failed")
	runs := w["runs"].([]any)
	if w["status"] != "succeeded" || len(runs) != 2 {
		t.Fatalf("workflow: %v", w)
	}
	log := runs[1].(map[string]any)["result"].(map[string]any)["log"].(string)
	t.Logf("writer log: %s", log)
	if !strings.Contains(log, "SUMMARY of FINDING: hello-from-docs") || !strings.Contains(log, "403 Forbidden") || strings.Contains(log, "writer-egress: hello-from-docs") {
		t.Fatalf("writer: %s", log)
	}
	// A failing step stops the workflow; the next step never starts.
	w = wf(map[string]any{"name": "fails", "steps": []any{
		map[string]any{"agent_id": researcher, "run": sh("exit 3")},
		map[string]any{"agent_id": writer, "run": write, "use_input": true},
	}}, 202)
	w = waitStatus(w["id"].(string), "failed", "succeeded")
	if w["status"] != "failed" || len(w["runs"].([]any)) != 1 || !strings.Contains(w["error"].(string), "ended failed") {
		t.Fatalf("failing workflow: %v", w)
	}
	// Rejection cancels; the kill switch stops a workflow at its next step.
	w = wf(map[string]any{"name": "rejected", "steps": []any{
		map[string]any{"agent_id": researcher, "run": research},
		map[string]any{"agent_id": writer, "run": write, "approval": true, "use_input": true},
	}}, 202)
	rid := w["id"].(string)
	waitStatus(rid, "awaiting_approval")
	if w = e.do("POST", a+"/agent-workflows/"+rid+"/decide", appr, map[string]any{"approve": false}, 200); w["status"] != "cancelled" {
		t.Fatalf("rejected: %v", w)
	}
	w = wf(map[string]any{"name": "killed", "steps": []any{
		map[string]any{"agent_id": researcher, "run": research},
		map[string]any{"agent_id": writer, "run": write, "approval": true, "use_input": true},
	}}, 202)
	kid := w["id"].(string)
	waitStatus(kid, "awaiting_approval")
	e.do("PUT", a+"/kill-switch", tok, map[string]any{"engaged": true, "reason": "test"}, 200)
	w = e.do("POST", a+"/agent-workflows/"+kid+"/decide", appr, map[string]any{"approve": true}, 200)
	if w["status"] != "failed" || !strings.Contains(w["error"].(string), "kill switch") {
		t.Fatalf("killed: %v", w)
	}
	if items := e.do("GET", a+"/agent-workflows", tok, nil, 200)["items"].([]any); len(items) != 4 {
		t.Fatalf("workflows: %d", len(items))
	}
}
