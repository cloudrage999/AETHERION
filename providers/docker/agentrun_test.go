package docker

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveAgentRun runs an agent in the sandbox against two services on the uplink network:
// the allowlisted one is reachable through the gate, the other is refused, direct egress
// (by name or by address) has no route, and the broker serves only the granted secret to the
// holder of the run token. Secret values never appear in the gate's decision log.
func TestLiveAgentRun(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	gateImage := providertest.Env(t, "AETHER_TEST_WS_FORWARDER_IMAGE", "scripts/test-targets.sh workspaces")
	cn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	c, err := newClient(cn)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	up := "aeth-agent-uplink-test"
	_, _ = c.Do(ctx, "POST", "/networks/create", map[string]any{"Name": up, "Driver": "bridge"}, nil)
	defer c.Do(ctx, "DELETE", "/networks/"+up, nil, nil)
	// The services need an httpd; the alpine image's busybox has none.
	svcImage := os.Getenv("AETHER_TEST_HTTPD_IMAGE")
	if svcImage == "" {
		svcImage = "rancher/mirrored-library-busybox:1.36.1"
	}
	ips := map[string]string{}
	for _, svc := range []string{"allowed-svc", "denied-svc"} {
		_, _ = c.Do(ctx, "DELETE", "/containers/"+svc+"?force=true", nil, nil)
		body := map[string]any{"Image": svcImage, "Cmd": []string{"sh", "-c", "mkdir /w && echo hello-from-" + svc + " > /w/index.html && exec httpd -f -p 8080 -h /w"},
			"HostConfig": map[string]any{"NetworkMode": up}}
		if _, err := c.Do(ctx, "POST", "/containers/create?name="+svc, body, nil); err != nil {
			t.Fatal(err)
		}
		defer c.Do(ctx, "DELETE", "/containers/"+svc+"?force=true", nil, nil)
		if _, err := c.Do(ctx, "POST", "/containers/"+svc+"/start", nil, nil); err != nil {
			t.Fatal(err)
		}
		var in struct {
			NetworkSettings struct {
				Networks map[string]struct{ IPAddress string }
			}
		}
		if _, err := c.Do(ctx, "GET", "/containers/"+svc+"/json", nil, &in); err != nil {
			t.Fatal(err)
		}
		ips[svc] = in.NetworkSettings.Networks[up].IPAddress
	}
	script := `w() { o=$(wget -q -T 5 -O- "$@" 2>&1); rc=$?; echo "$o rc=$rc" | tr '\n' ' '; }
echo "allowed: $(w http://allowed-svc:8080/)"
echo "denied: $(w http://denied-svc:8080/)"
echo "direct-name: $(w -Y off http://allowed-svc:8080/)"
echo "direct-ip: $(w -Y off http://$TARGET_IP:8080/)"
echo "ip-via-gate: $(w http://$TARGET_IP:8080/)"
echo "secret: $(w --header "Authorization: Bearer $AETH_BROKER_TOKEN" $AETH_BROKER_URL/v1/secrets/db)"
echo "ungranted: $(w --header "Authorization: Bearer $AETH_BROKER_TOKEN" $AETH_BROKER_URL/v1/secrets/other)"
echo "badtoken: $(w --header "Authorization: Bearer nope" $AETH_BROKER_URL/v1/secrets/db)"
echo "uid: $(id -u)"
touch /etc/x 2>/dev/null && echo "rootfs: writable" || echo "rootfs: read-only"`
	res, err := (&Provider{}).AgentRun(ctx, cn, provider.AgentRunRequest{Name: "test-run-1", Image: "alpine:3.20", Command: []string{"sh", "-c", script},
		Env: map[string]string{"TARGET_IP": ips["allowed-svc"]}, Allow: []string{"allowed-svc"}, GateImage: gateImage, UplinkNetwork: up,
		CPUs: 0.5, MemoryMB: 64, Pids: 64, Timeout: time.Minute, Secrets: map[string]string{"db": "pa55-w0rd-value"}, BrokerToken: "run-token-0123456789abcdefghij"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("log:\n%s\negress: %+v", res.Log, res.Egress)
	lines := map[string]string{}
	for _, l := range strings.Split(res.Log, "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok {
			lines[k] = v
		}
	}
	check := func(k string, ok func(string) bool) {
		if !ok(lines[k]) {
			t.Errorf("%s: %q", k, lines[k])
		}
	}
	has := func(s string) func(string) bool { return func(v string) bool { return strings.Contains(v, s) } }
	not0 := func(v string) bool { return strings.Contains(v, "rc=") && !strings.Contains(v, " rc=0") }
	check("allowed", has("hello-from-allowed-svc"))
	check("denied", func(v string) bool { return not0(v) && !strings.Contains(v, "hello-from") })
	check("direct-name", func(v string) bool { return not0(v) && !strings.Contains(v, "hello-from") })
	check("direct-ip", func(v string) bool { return not0(v) && !strings.Contains(v, "hello-from") })
	check("ip-via-gate", func(v string) bool { return not0(v) && !strings.Contains(v, "hello-from") })
	check("secret", has("pa55-w0rd-value"))
	check("ungranted", func(v string) bool { return not0(v) && !strings.Contains(v, "pa55") })
	check("badtoken", func(v string) bool { return not0(v) && !strings.Contains(v, "pa55") })
	check("uid", has("65534"))
	check("rootfs", has("read-only"))
	if res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("exit %d timed out %v", res.ExitCode, res.TimedOut)
	}
	var sawDenied, sawSecret bool
	for _, e := range res.Egress {
		if e.Kind == "egress" && e.Host == "denied-svc" && !e.Allowed {
			sawDenied = true
		}
		if e.Kind == "secret" && e.Name == "db" && e.Allowed {
			sawSecret = true
		}
		if strings.Contains(e.Reason+e.Host+e.Name, "pa55") {
			t.Fatal("secret value in the gate log")
		}
	}
	if !sawDenied || !sawSecret {
		t.Fatalf("egress log: %+v", res.Egress)
	}
	// Nothing is left behind.
	var nets []struct{ Name string }
	_, _ = c.Do(ctx, "GET", `/networks?filters={"name":["aeth-agent-test-run-1"]}`, nil, &nets)
	if in, _ := c.inspect(ctx, "aeth-agent-test-run-1-gate"); in != nil || len(nets) != 0 {
		t.Fatal("run resources left behind")
	}
	// A run that overstays its timeout is killed.
	res, err = (&Provider{}).AgentRun(ctx, cn, provider.AgentRunRequest{Name: "test-run-2", Image: "alpine:3.20", Command: []string{"sleep", "60"},
		GateImage: gateImage, UplinkNetwork: up, CPUs: 0.5, MemoryMB: 64, Pids: 64, Timeout: 2 * time.Second, BrokerToken: "run-token-0123456789abcdefghij"})
	if err != nil || !res.TimedOut {
		t.Fatalf("timeout: %+v %v", res, err)
	}
}
