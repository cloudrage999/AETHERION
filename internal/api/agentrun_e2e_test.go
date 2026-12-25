package api_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestAgentSandboxRuns runs an agent in the Docker sandbox through the control plane and a
// real worker (CAP-AIF-009): egress narrowed to the agent's own rules, an allowlisted service
// reachable through the gate, another refused, the granted secret served by name while the
// API and the audit log carry only names, and the kill switch stopping new runs.
func TestAgentSandboxRuns(t *testing.T) {
	host := os.Getenv("AETHER_TEST_DOCKER_HOST")
	gate := os.Getenv("AETHER_TEST_WS_FORWARDER_IMAGE")
	if host == "" || gate == "" {
		t.Skip("AETHER_TEST_DOCKER_HOST and AETHER_TEST_WS_FORWARDER_IMAGE not set (scripts/test-targets.sh workspaces)")
	}
	svcImage := os.Getenv("AETHER_TEST_HTTPD_IMAGE")
	if svcImage == "" {
		svcImage = "rancher/mirrored-library-busybox:1.36.1"
	}
	dockerCLI := func(t *testing.T, args ...string) { _ = exec.Command("docker", args...).Run() }
	up := "aeth-agent-e2e-uplink"
	dockerCLI(t, "network", "rm", up)
	dockerCLI(t, "network", "create", up)
	t.Cleanup(func() {
		dockerCLI(t, "rm", "-f", "agent-e2e-allowed", "agent-e2e-denied")
		dockerCLI(t, "network", "rm", up)
	})
	for name, alias := range map[string]string{"agent-e2e-allowed": "docs.allowed.test", "agent-e2e-denied": "api.denied.test"} {
		dockerCLI(t, "rm", "-f", name)
		dockerCLI(t, "run", "-d", "--name", name, "--network", up, "--network-alias", alias, svcImage, "sh", "-c",
			"mkdir /w && echo hello-from-"+alias+" > /w/index.html && exec httpd -f -p 8080 -h /w")
	}

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	a := o + "/ai"
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "agent-host", "provider": "docker", "config": map[string]any{"host": host, "allow_local_socket": true}}, 201)["connection"].(map[string]any)["id"].(string)
	agent := e.do("POST", a+"/agents", tok, map[string]any{"name": "researcher", "purpose": "Reads docs", "role": "viewer", "scopes": []string{"read"},
		"egress": []string{"*.allowed.test"}, "ttl_days": 1}, 201)["id"].(string)
	start := func(body map[string]any, want int) map[string]any {
		return e.do("POST", a+"/agents/"+agent+"/runs", tok, body, want)
	}
	start(map[string]any{"image": "alpine:3.20"}, 404) // no sandbox configured
	sandbox := map[string]any{"connection_id": conn, "gate_image": gate, "uplink_network": up, "image_prefixes": []string{"alpine:"}, "max_cpus": 1, "max_memory_mb": 256, "max_timeout_s": 120}
	e.do("PUT", a+"/agent-sandbox", tok, map[string]any{"connection_id": conn, "gate_image": gate, "uplink_network": "host", "image_prefixes": []string{"alpine:"}, "max_cpus": 1, "max_memory_mb": 256, "max_timeout_s": 120}, 400)
	e.do("PUT", a+"/agent-sandbox", tok, sandbox, 200)
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "docs-key", "value": "docs-key-value-123"}, 201)["ref"].(string)

	start(map[string]any{"image": "ubuntu:24.04"}, 403)                                          // not on the image list
	start(map[string]any{"image": "alpine:3.20", "egress": []string{"api.denied.test"}}, 403)    // outside the agent's rules
	start(map[string]any{"image": "alpine:3.20", "env": map[string]any{"HTTP_PROXY": "x"}}, 400) // reserved
	start(map[string]any{"image": "alpine:3.20", "secrets": map[string]any{"k": "not-a-ref"}}, 400)
	start(map[string]any{"image": "alpine:3.20", "timeout_s": 999}, 400) // above the ceiling

	script := `w() { o=$(wget -q -T 5 -O- "$@" 2>&1); echo "$o rc=$?" | tr '\n' ' '; echo; }
echo "allowed: $(w http://docs.allowed.test:8080/)"
echo "denied: $(w http://api.denied.test:8080/)"
echo "secret: $(w --header "Authorization: Bearer $AETH_BROKER_TOKEN" $AETH_BROKER_URL/v1/secrets/docs)"
echo "other: $(w --header "Authorization: Bearer $AETH_BROKER_TOKEN" $AETH_BROKER_URL/v1/secrets/admin)"`
	run := start(map[string]any{"image": "alpine:3.20", "command": []string{"sh", "-c", script}, "secrets": map[string]any{"docs": ref}, "timeout_s": 60}, 202)
	id := run["id"].(string)
	if run["status"] != "queued" || len(run["secrets"].([]any)) != 1 || run["secrets"].([]any)[0] != "docs" || strings.Contains(string(e.rawText("GET", a+"/agent-runs/"+id, tok)), "docs-key-value") {
		t.Fatalf("run: %v", run)
	}
	var got map[string]any
	e.driveFor(2*time.Minute, func() bool {
		got = e.do("GET", a+"/agent-runs/"+id, tok, nil, 200)
		return got["status"] != "queued"
	})
	res := got["result"].(map[string]any)
	log := res["log"].(string)
	t.Logf("run: %s\n%s", got["status"], log)
	if got["status"] != "succeeded" || !strings.Contains(log, "allowed: hello-from-docs.allowed.test") || strings.Contains(log, "hello-from-api.denied.test") ||
		!strings.Contains(log, "secret: docs-key-value-123") || strings.Contains(log, "other: docs-key") {
		t.Fatalf("run: %v", got)
	}
	var denied, served bool
	for _, x := range res["egress"].([]any) {
		ev := x.(map[string]any)
		denied = denied || (ev["host"] == "api.denied.test" && ev["allowed"] == false)
		served = served || (ev["name"] == "docs" && ev["allowed"] == true)
	}
	if !denied || !served {
		t.Fatalf("egress: %v", res["egress"])
	}
	// The audit trail names the secrets it issued, never their values.
	audit := string(e.rawText("GET", o+"/audit?limit=200", tok))
	if !strings.Contains(audit, "ai.agent_run.finished") || !strings.Contains(audit, "ai.agent_run.started") || strings.Contains(audit, "docs-key-value-123") {
		t.Fatalf("audit: %.2000s", audit)
	}
	if items := e.do("GET", a+"/agents/"+agent+"/runs", tok, nil, 200)["items"].([]any); len(items) != 1 {
		t.Fatalf("runs: %v", items)
	}
	// The kill switch stops new runs.
	e.do("PUT", a+"/kill-switch", tok, map[string]any{"engaged": true, "reason": "test"}, 200)
	start(map[string]any{"image": "alpine:3.20"}, 403)
}
