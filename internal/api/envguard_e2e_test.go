package api_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestEnvironmentGuardrails covers CAP-ENV-011's budget, network policy and identity on a real
// nftables host and a real Kubernetes API server.
func TestEnvironmentGuardrails(t *testing.T) {
	fwAddr := os.Getenv("AETHER_TEST_FIREWALL_ADDR")
	k8s := os.Getenv("AETHER_TEST_K8S_SERVER")
	if fwAddr == "" || k8s == "" {
		t.Skip("AETHER_TEST_FIREWALL_ADDR and AETHER_TEST_K8S_SERVER not set (scripts/test-targets.sh firewall, k3s)")
	}
	read := func(env string) string {
		b, err := os.ReadFile(os.Getenv(env))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	connect := func(name, prov, secret string, cfg map[string]any) string {
		body := map[string]any{"name": name, "provider": prov, "config": cfg, "discover": true}
		if secret != "" {
			body["secret_ref"] = e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-secret", "value": secret}, 201)["ref"].(string)
		}
		id := m(e.do("POST", o+"/connections", tok, body, 201)["connection"])["id"].(string)
		e.drive(func() bool {
			c := m(e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"])
			if c["status"] == "error" {
				t.Fatalf("%s connection: %v", name, c)
			}
			return c["status"] == "connected"
		})
		return id
	}
	sim := connect("sim", "simulated", "", nil)
	host, ps, _ := strings.Cut(fwAddr, ":")
	port, _ := strconv.Atoi(ps)
	fw := connect("edge-fw", "nftables", read("AETHER_TEST_SSH_CLIENT_KEY")+"\n",
		map[string]any{"host": host, "port": port, "user": "aeth", "host_key": read("AETHER_TEST_FIREWALL_HOST_KEY"), "confirm_seconds": 8})
	k3s := connect("k3s", "kubernetes", read("AETHER_TEST_K8S_TOKEN"), map[string]any{"server": k8s, "ca_cert": read("AETHER_TEST_K8S_CA"),
		"namespaces": []string{"default"}})
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-guard@example.test", "display_name": "Approver", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-guard@example.test", "long-enough-password")
	settle := func(id string) map[string]any {
		t.Helper()
		got := e.waitTerminal(tok, org, id)
		if got["status"] == "awaiting_approval" {
			e.do("POST", o+"/changes/"+id+"/approve", appr, map[string]any{"comment": "ok"}, 200)
			got = e.waitTerminal(tok, org, id)
		}
		return got
	}

	src := `apiVersion: aetherion.io/v1
kind: Blueprint
metadata: {name: guarded-app, version: 1.0.0, title: Guarded app, owner: platform}
constraints: {environment_types: [test]}
bindings:
  - {name: platform, provider: simulated}
  - {name: edge, provider: nftables}
  - {name: cluster, provider: kubernetes}
resources:
  - id: payments
    binding: platform
    operation: simulated.scale_deployment
    params: {deployment: payments, replicas: 3}
    teardown: {operation: simulated.scale_deployment, params: {deployment: payments, replicas: 2}}
`
	bp := e.do("POST", o+"/blueprints", tok, map[string]any{"source": src}, 201)["id"].(string)
	e.do("POST", o+"/blueprints/"+bp+"/publish", tok, nil, 200)
	e.do("PUT", o+"/cost-rates", tok, map[string]any{"provider": "simulated", "operation": "simulated.scale_deployment", "monthly": 150, "currency": "EUR"}, 200)
	env := e.do("POST", o+"/environments", tok, map[string]any{"name": "guarded", "type": "test", "blueprint_id": bp,
		"bindings": map[string]any{"platform": sim, "edge": fw, "cluster": k3s}, "ttl_hours": 4}, 201)
	id := env["id"].(string)
	g := o + "/environments/" + id + "/guardrails"
	e.drive(func() bool { return e.do("GET", o+"/environments/"+id, tok, nil, 200)["status"] == "ready" })

	// ---- budget ----
	e.do("PUT", g+"/budget", tok, map[string]any{"amount": 100, "currency": "EUR", "enforce": true}, 409) // below its own 150 estimate
	gr := e.do("PUT", g+"/budget", tok, map[string]any{"amount": 400, "currency": "EUR", "enforce": true}, 200)
	if b := m(gr["budget"]); b["scope_kind"] != "environment" || b["scope_id"] != id || b["amount"].(float64) != 400 {
		t.Fatalf("budget: %v", b)
	}
	e.do("POST", o+"/environments/"+id+"/extend", tok, map[string]any{"ttl_hours": 6}, 200)
	today := time.Now().UTC().Format("2006-01-02")
	e.do("POST", o+"/costs/import", tok, map[string]any{"source": "cloud-bill", "kind": "actual", "currency": "EUR", "granularity": "day",
		"records": []any{map[string]any{"key": "g1", "period_start": today + "T00:00:00Z", "period_end": today + "T23:59:59Z", "amount": 420, "environment_id": id}}}, 201)
	if b := m(e.do("GET", g, tok, nil, 200)["budget"]); b["status"] != "over" || b["spent"].(float64) != 420 {
		t.Fatalf("spent budget: %v", b)
	}
	if msg := fmt.Sprint(e.do("POST", o+"/environments/"+id+"/extend", tok, map[string]any{"ttl_hours": 6}, 409)); !strings.Contains(msg, "spent") {
		t.Fatalf("extend over budget: %s", msg)
	}
	e.do("PUT", g+"/budget", tok, map[string]any{"amount": 900, "currency": "EUR", "enforce": true}, 200)
	e.do("POST", o+"/environments/"+id+"/extend", tok, map[string]any{"ttl_hours": 6}, 200)

	// ---- network policy on the nftables host: enforced, then widened ----
	e.do("PUT", g+"/network", tok, map[string]any{"connection_id": "00000000-0000-0000-0000-000000000000", "ingress": map[string]any{"default": "deny"}}, 400)
	e.do("PUT", g+"/network", tok, map[string]any{"connection_id": fw, "ingress": map[string]any{"default": "block"}}, 400)
	mgmt := map[string]any{"proto": "tcp", "ports": []any{port}, "comment": "management"}
	narrow := map[string]any{"connection_id": fw,
		"ingress": map[string]any{"default": "deny", "rules": []any{mgmt, map[string]any{"proto": "tcp", "ports": []any{28080}, "cidrs": []any{"10.255.0.0/16"}}}},
		"egress":  map[string]any{"default": "allow"},
		"expect":  []any{map[string]any{"port": 28080, "open": false}}}
	gr = e.do("PUT", g+"/network", tok, narrow, 202)
	n := m(gr["network"])
	if n["status"] != "pending" || n["provider"] != "nftables" || m(m(n["rendered"])["input"])["policy"] != "drop" {
		t.Fatalf("network: %v", n)
	}
	e.do("PUT", g+"/network", tok, narrow, 409) // previous change still in progress
	c := settle(n["change_id"].(string))
	if c["status"] != "succeeded" || c["origin"] != "environment_guardrail" || c["environment_id"] != id {
		t.Fatalf("network change: %v %v", c["status"], c["verification"])
	}
	if st := m(e.do("GET", g, tok, nil, 200)["network"])["status"]; st != "applied" {
		t.Fatalf("network status %v", st)
	}
	probe := func() bool {
		cn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "28080"), 2*time.Second)
		if err == nil {
			cn.Close()
		}
		return err == nil
	}
	if probe() {
		t.Fatal("port 28080 answers although the environment's policy denies it")
	}
	wide := map[string]any{"connection_id": fw,
		"ingress": map[string]any{"default": "deny", "rules": []any{mgmt, map[string]any{"proto": "tcp", "ports": []any{28080}}}},
		"expect":  []any{map[string]any{"port": 28080, "open": true}}}
	n = m(e.do("PUT", g+"/network", tok, wide, 202)["network"])
	if c := settle(n["change_id"].(string)); c["status"] != "succeeded" {
		t.Fatalf("widen: %v %v", c["status"], c["verification"])
	}
	if !probe() {
		t.Fatal("port 28080 closed after the policy allowed it")
	}
	// Moving the policy to another binding needs the old one removed first.
	e.do("PUT", g+"/network", tok, map[string]any{"connection_id": k3s, "namespace": "default", "ingress": map[string]any{"default": "deny"}}, 409)
	n = m(e.do("DELETE", g+"/network", tok, nil, 202)["network"])
	if c := settle(n["change_id"].(string)); c["status"] != "succeeded" {
		t.Fatalf("remove: %v %v", c["status"], c["verification"])
	}
	if st := m(e.do("GET", g, tok, nil, 200)["network"])["status"]; st != "removed" {
		t.Fatalf("after removal: %v", st)
	}

	// ---- network policy as a Kubernetes NetworkPolicy ----
	e.do("PUT", g+"/network", tok, map[string]any{"connection_id": k3s, "namespace": "default",
		"ingress": map[string]any{"default": "allow", "rules": []any{map[string]any{"proto": "tcp", "ports": []any{80}}}}}, 400) // k8s can only allow
	e.do("PUT", g+"/network", tok, map[string]any{"connection_id": k3s, "ingress": map[string]any{"default": "deny"}}, 400) // namespace required
	n = m(e.do("PUT", g+"/network", tok, map[string]any{"connection_id": k3s, "namespace": "default",
		"ingress": map[string]any{"default": "deny", "rules": []any{map[string]any{"proto": "tcp", "ports": []any{8080}, "cidrs": []any{"10.0.0.0/8"}}}},
		"egress":  map[string]any{"default": "deny", "rules": []any{map[string]any{"proto": "udp", "ports": []any{53}}}}}, 202)["network"])
	if c := settle(n["change_id"].(string)); c["status"] != "succeeded" {
		t.Fatalf("k8s policy: %v %v", c["status"], c["verification"])
	}
	kube := func(path string) (int, map[string]any) {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(read("AETHER_TEST_K8S_CA")))
		cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		req, _ := http.NewRequest("GET", k8s+path, nil)
		req.Header.Set("Authorization", "Bearer "+read("AETHER_TEST_K8S_TOKEN"))
		res, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	code, np := kube("/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/aeth-env-guarded")
	if code != 200 {
		t.Fatalf("NetworkPolicy not found: %d", code)
	}
	spec := m(np["spec"])
	if fmt.Sprint(spec["policyTypes"]) != "[Ingress Egress]" || !strings.Contains(fmt.Sprint(spec["ingress"]), "10.0.0.0/8") || !strings.Contains(fmt.Sprint(spec["egress"]), "53") {
		t.Fatalf("NetworkPolicy spec: %v", spec)
	}

	// ---- identity ----
	e.do("POST", g+"/identity", tok, map[string]any{"role": "admin"}, 400)
	gr = e.do("POST", g+"/identity", tok, map[string]any{"role": "viewer", "ttl_days": 7}, 201)
	ident := m(gr["identity"])
	if ident["secret_ref"] != "local:env-"+id+"-identity" || ident["role"] != "viewer" || strings.Contains(fmt.Sprint(gr), "aeth_") {
		t.Fatalf("identity: %v", gr)
	}
	e.do("POST", g+"/identity", tok, map[string]any{"role": "viewer"}, 409)
	plain, err := e.srv.Secrets.Resolve(e.ctx, mustOrgID(e, tok, org), ident["secret_ref"].(string))
	if err != nil || plain == "" {
		t.Fatalf("stored token: %v", err)
	}
	e.do("GET", o+"/environments/"+id, plain, nil, 200)
	e.do("POST", o+"/environments/"+id+"/extend", plain, map[string]any{"ttl_hours": 6}, 403) // a viewer cannot change it
	var guardEvents, leaks int
	if err := e.srv.DB.Pool.QueryRow(e.ctx, `SELECT count(*) FILTER (WHERE type='environment.guardrail_changed'), count(*) FILTER (WHERE payload::text LIKE '%'||$1||'%') FROM outbox`, plain).Scan(&guardEvents, &leaks); err != nil {
		t.Fatal(err)
	}
	if guardEvents < 5 || leaks != 0 {
		t.Fatalf("guardrail events %d, events containing the token %d", guardEvents, leaks)
	}
	var audited int
	_ = e.srv.DB.Pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE payload::text LIKE '%'||$1||'%'`, plain).Scan(&audited)
	if audited != 0 {
		t.Fatal("the identity token leaked into the audit log")
	}

	// ---- teardown revokes the identity, removes the policy and archives the budget ----
	e.do("POST", o+"/environments/"+id+"/teardown", tok, map[string]any{"reason": "done"}, 200)
	e.drive(func() bool { return e.do("GET", o+"/environments/"+id, tok, nil, 200)["status"] == "torn_down" })
	e.do("GET", o+"/environments/"+id, plain, nil, 401)
	gr = e.do("GET", g, tok, nil, 200)
	if m(gr["identity"])["revoked_at"] == nil || m(gr["budget"])["archived_at"] == nil || m(gr["network"])["status"] != "removing" {
		t.Fatalf("after teardown: %v", gr)
	}
	if c := settle(m(gr["network"])["change_id"].(string)); c["status"] != "succeeded" {
		t.Fatalf("teardown removal: %v %v", c["status"], c["verification"])
	}
	if code, _ := kube("/apis/networking.k8s.io/v1/namespaces/default/networkpolicies/aeth-env-guarded"); code != 404 {
		t.Fatalf("NetworkPolicy still present after teardown: %d", code)
	}
	if st := m(e.do("GET", g, tok, nil, 200)["network"])["status"]; st != "removed" {
		t.Fatalf("after teardown removal: %v", st)
	}
	e.do("PUT", g+"/budget", tok, map[string]any{"amount": 900, "currency": "EUR"}, 409)
}
