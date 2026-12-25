package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

// TestSSHWorkspaceIDEAccess creates an SSH workspace through the API on a live Docker host and
// connects the way a desktop IDE does: with the owner's key, the known_hosts line the API
// returns (no trust on first use) and the ssh_config alias the VS Code and JetBrains links
// name (CAP-DEV-009).
func TestSSHWorkspaceIDEAccess(t *testing.T) {
	host, fwd, image := os.Getenv("AETHER_TEST_DOCKER_HOST"), os.Getenv("AETHER_TEST_WS_FORWARDER_IMAGE"), os.Getenv("AETHER_TEST_WS_SSH_IMAGE")
	if host == "" || fwd == "" || image == "" {
		t.Skip("AETHER_TEST_DOCKER_HOST, AETHER_TEST_WS_FORWARDER_IMAGE and AETHER_TEST_WS_SSH_IMAGE not set (scripts/test-targets.sh workspaces)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev9@example.test", "display_name": "Dev", "role": "developer", "password": "developer-long-password"}, 201)
	dev := e.login("dev9@example.test", "developer-long-password")
	dockerConn := e.do("POST", o+"/connections", tok, map[string]any{"name": "ws-host", "provider": "docker", "config": map[string]any{"host": host, "allow_local_socket": true}}, 201)["connection"].(map[string]any)["id"].(string)
	settings := map[string]any{"connection_id": dockerConn, "forwarder_image": fwd, "max_per_user": 2, "max_cpus": 2, "max_memory_mb": 2048,
		"default_ttl_hours": 8, "max_ttl_hours": 24, "idle_stop_minutes": 30}
	e.do("PUT", o+"/workspaces/settings", tok, settings, 200)

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " dev@laptop"

	// No image configured for ssh yet: the error says how to get one.
	if r := e.do("POST", o+"/workspaces", dev, map[string]any{"name": "remote", "ide": "ssh", "ssh_keys": []string{pub}}, 400); !strings.Contains(fmt.Sprint(r), "deploy/images/workspace-ssh") {
		t.Fatalf("no image: %v", r)
	}
	settings["images"] = map[string]any{"ssh": image}
	e.do("PUT", o+"/workspaces/settings", tok, settings, 200)
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "remote", "ide": "ssh"}, 400)
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "remote", "ide": "ssh", "ssh_keys": []string{"ssh-rsa AAAA garbage"}}, 400)
	e.do("POST", o+"/workspaces", dev, map[string]any{"name": "remote", "ssh_keys": []string{pub}}, 400) // keys only for ssh
	id := e.do("POST", o+"/workspaces", dev, map[string]any{"name": "remote", "ide": "ssh", "cpus": 1, "memory_mb": 512, "ssh_keys": []string{pub}}, 202)["workspace"].(map[string]any)["id"].(string)
	t.Cleanup(func() {
		e.do("DELETE", o+"/workspaces/"+id, tok, nil, 0)
		e.drive(func() bool {
			var n int
			_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
				return tx.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind='workspace.op' AND status IN ('queued','leased')`).Scan(&n)
			})
			return n == 0
		})
	})
	var ws map[string]any
	e.drive(func() bool {
		ws = e.do("GET", o+"/workspaces/"+id, dev, nil, 200)["workspace"].(map[string]any)
		return ws["pending_action"] == nil
	})
	if ws["status"] != "running" || ws["ide"] != "ssh" || len(ws["ssh_keys"].([]any)) != 1 {
		t.Fatalf("workspace: %v", ws)
	}
	e.do("GET", o+"/workspaces/"+id+"/access", tok, nil, 403) // owner only
	acc := m(e.do("GET", o+"/workspaces/"+id+"/access", dev, nil, 200)["access"])
	sa := m(acc["ssh"])
	if acc["token"] != nil || !strings.HasPrefix(acc["url"].(string), "ssh://workspace@127.0.0.1:") || sa["user"] != "workspace" ||
		!strings.HasPrefix(m(sa["links"])["vscode"].(string), "vscode://vscode-remote/ssh-remote+aeth-remote/home/workspace") ||
		!strings.Contains(m(sa["links"])["jetbrains_gateway"].(string), fmt.Sprintf("port=%v", sa["port"])) ||
		!strings.Contains(sa["ssh_config"].(string), "Host aeth-remote") {
		t.Fatalf("access: %v", acc)
	}
	// Connect as an IDE would, pinning the host key from known_hosts.
	_, _, hostKey, _, _, err := ssh.ParseKnownHosts([]byte(sa["known_hosts"].(string)))
	if err != nil {
		t.Fatalf("known_hosts: %v", err)
	}
	addr := fmt.Sprintf("%s:%v", sa["host"], sa["port"])
	var cl *ssh.Client
	for i := 0; i < 40; i++ {
		if cl, err = ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "workspace", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 5 * time.Second}); err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("ssh: %v", err)
	}
	defer cl.Close()
	s, _ := cl.NewSession()
	out, err := s.CombinedOutput("whoami && cd /home/workspace && pwd")
	if err != nil || strings.TrimSpace(string(out)) != "workspace\n/home/workspace" {
		t.Fatalf("session: %q %v", out, err)
	}
	// The public key appears in the audit trail only as a count.
	for _, it := range e.do("GET", o+"/audit?limit=200", tok, nil, 200)["items"].([]any) {
		if strings.Contains(fmt.Sprint(it), "AAAA") {
			t.Fatalf("audit carries key material: %v", it)
		}
	}
}
