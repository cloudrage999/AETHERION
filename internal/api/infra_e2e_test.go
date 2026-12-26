package api_test

// Infrastructure providers end to end against real targets (CAP-INF-001/006/007/008/018,
// CAP-INT-011/014/020/022/023): a k3s cluster, an OpenSSH server and the tofu binary, as
// started by scripts/test-targets.sh. Each part skips when its target is not configured.

import (
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLiveInfrastructure(t *testing.T) {
	k8s, sshAddr := os.Getenv("AETHER_TEST_K8S_SERVER"), os.Getenv("AETHER_TEST_SSH_ADDR")
	tofu := os.Getenv("AETHER_TOFU_BIN")
	if tofu == "" {
		tofu = "tofu"
	}
	_, tofuErr := exec.LookPath(tofu)
	if k8s == "" && sshAddr == "" && tofuErr != nil {
		t.Skip("no live targets configured (scripts/test-targets.sh, AETHER_TOFU_BIN)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	// Helpers fail the subtest that runs them, so one target's failure does not hide the
	// others' results (a fatal on the parent once stopped the ssh and opentofu subtests).
	ft := t
	use := func(st *testing.T) { ft, e.t = st, st }
	read := func(env string) string {
		b, err := os.ReadFile(os.Getenv(env))
		if err != nil {
			ft.Fatal(err)
		}
		return string(b)
	}
	connect := func(name, prov, secret string, cfg map[string]any) string {
		body := map[string]any{"name": name, "provider": prov, "discover": true, "config": cfg}
		if secret != "" {
			body["secret_ref"] = e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-secret", "value": secret}, 201)["ref"].(string)
		}
		id := e.do("POST", o+"/connections", tok, body, 201)["connection"].(map[string]any)["id"].(string)
		e.drive(func() bool {
			c := e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"].(map[string]any)
			if c["status"] == "error" {
				ft.Fatalf("%s connection: %v", name, c)
			}
			return c["status"] == "connected"
		})
		return id
	}
	entities := func(typ, conn string) []any {
		return e.do("GET", o+"/entities?type="+typ+"&connection_id="+conn, tok, nil, 200)["items"].([]any)
	}
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-infra@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-infra@example.test", "long-enough-password")
	change := func(conn, op string, params map[string]any, want string) map[string]any {
		ft.Helper()
		c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": conn, "operation": op, "params": params}, 201)
		got := e.waitTerminal(tok, org, c["id"].(string))
		if got["status"] == "awaiting_approval" { // risk-based policy: someone else approves
			e.do("POST", o+"/changes/"+c["id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
			got = e.waitTerminal(tok, org, c["id"].(string))
		}
		if got["status"] != want {
			ft.Fatalf("%s: status %v, want %s: %v", op, got["status"], want, got["verification"])
		}
		if got["simulated"] == true {
			ft.Fatal("real providers are not simulated")
		}
		return got
	}

	t.Run("kubernetes", func(t *testing.T) {
		use(t)
		if k8s == "" {
			t.Skip("AETHER_TEST_K8S_SERVER not set")
		}
		ns := "aeth-e2e-" + time.Now().UTC().Format("150405")
		id := connect("k3s", "kubernetes", read("AETHER_TEST_K8S_TOKEN"), map[string]any{"server": k8s, "ca_cert": read("AETHER_TEST_K8S_CA"),
			"namespaces": []string{ns}, "allow_cluster_scoped": true})
		if len(entities("k8s.node", id)) == 0 || len(entities("k8s.cluster", id)) != 1 {
			t.Fatal("cluster and nodes must be in the inventory")
		}
		manifest := `apiVersion: v1
kind: Namespace
metadata: {name: ` + ns + `}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: ` + ns + `}
spec:
  replicas: 1
  selector: {matchLabels: {app: api}}
  template:
    metadata: {labels: {app: api}}
    spec:
      containers: [{name: api, image: "registry.invalid/api:1.0"}]
`
		// The image cannot be pulled, so the configuration lands but the rollout never gets ready.
		got := change(id, "kubernetes.apply", map[string]any{"manifest": manifest, "wait_seconds": 3}, "partially_applied")
		if !strings.Contains(strings.ToLower(toJSON(got["verification"])), "rolled out") {
			t.Fatalf("verification must explain the rollout: %v", got["verification"])
		}
		change(id, "kubernetes.scale", map[string]any{"kind": "Deployment", "namespace": ns, "name": "api", "replicas": 0, "wait_seconds": 30}, "succeeded")
		change(id, "kubernetes.delete", map[string]any{"kind": "Namespace", "name": ns, "wait_seconds": 120}, "succeeded")
	})

	t.Run("ssh", func(t *testing.T) {
		use(t)
		if sshAddr == "" {
			t.Skip("AETHER_TEST_SSH_ADDR not set")
		}
		host, port, _ := strings.Cut(sshAddr, ":")
		dir := "/config/aeth-e2e"
		id := connect("host1", "ssh", read("AETHER_TEST_SSH_KEY"), map[string]any{"host": host, "port": atoiT(t, port), "user": os.Getenv("AETHER_TEST_SSH_USER"),
			"host_key": read("AETHER_TEST_SSH_HOST_KEY"), "allowed_paths": []string{dir}, "allowed_commands": []string{"mkdir -p " + dir}})
		if h := entities("host", id); len(h) != 1 {
			t.Fatalf("host entity: %v", h)
		}
		change(id, "ssh.run_command", map[string]any{"command": "mkdir -p " + dir}, "inconclusive")
		change(id, "ssh.write_file", map[string]any{"path": dir + "/motd", "content": "managed by AETHERION\n"}, "succeeded")
		change(id, "ssh.write_file", map[string]any{"path": dir + "/motd", "content": "changed\n"}, "succeeded")
		change(id, "ssh.restore_backup", map[string]any{"path": dir + "/motd"}, "succeeded")
	})

	t.Run("opentofu", func(t *testing.T) {
		use(t)
		if tofuErr != nil {
			t.Skip("tofu not installed")
		}
		id := connect("iac", "opentofu", "", map[string]any{"workspace": "e2e"})
		files := map[string]any{"main.tf": `resource "terraform_data" "net" { input = "10.0.0.0/24" }`}
		change(id, "opentofu.apply", map[string]any{"files": files}, "succeeded")
		c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": id, "operation": "opentofu.apply",
			"params": map[string]any{"files": files, "origin": "untrusted_pull_request"}}, 201)
		if st := e.waitTerminal(tok, org, c["id"].(string))["status"]; st != "failed" {
			t.Fatalf("an untrusted pull request must never be applied: %v", st)
		}
	})
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func atoiT(t *testing.T, s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
