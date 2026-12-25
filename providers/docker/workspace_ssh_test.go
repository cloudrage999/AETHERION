package docker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveSSHWorkspace runs an SSH workspace (CAP-DEV-009) from deploy/images/workspace-ssh:
// key-only login as the unprivileged user through the forwarder, a host key that matches the
// one derived from the token, refused wrong keys and passwords, no egress, and a home volume
// that survives a stop and start.
func TestLiveSSHWorkspace(t *testing.T) {
	host := providertest.Env(t, "AETHER_TEST_DOCKER_HOST", "export AETHER_TEST_DOCKER_HOST=unix:///var/run/docker.sock")
	fwdImage := providertest.Env(t, "AETHER_TEST_WS_FORWARDER_IMAGE", "scripts/test-targets.sh workspaces")
	image := os.Getenv("AETHER_TEST_WS_SSH_IMAGE")
	if image == "" {
		t.Skip("AETHER_TEST_WS_SSH_IMAGE not set (docker build -t aetherion/workspace-ssh:dev deploy/images/workspace-ssh)")
	}
	conn := provider.Connection{ID: "docker", Config: map[string]any{"host": host, "allow_local_socket": true}}
	p := New()
	ctx := context.Background()
	c, _ := newClient(conn)
	key := func() (ssh.Signer, string) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		return s, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	}
	owner, ownerPub := key()
	stranger, _ := key()
	name := "wsssh-" + fmt.Sprint(time.Now().Unix()%100000)
	token := "tok-0123456789abcdef0123456789"
	req := provider.WorkspaceRequest{Action: provider.WSEnsure, Name: name, IDE: "ssh", Image: image, Token: token, CPUs: 1, MemoryMB: 512,
		ForwarderImage: fwdImage, HelperImage: "alpine:3.20", SSHKeys: []string{ownerPub}}
	t.Cleanup(func() {
		r := req
		r.Action = provider.WSDelete
		_, _ = p.Workspace(ctx, conn, r)
	})
	// Keys are checked before anything is created.
	bad := req
	bad.SSHKeys = []string{"ssh-ed25519 not-a-key"}
	if _, err := p.Workspace(ctx, conn, bad); err == nil || !strings.Contains(err.Error(), "invalid SSH public key") {
		t.Fatalf("bad key: %v", err)
	}
	bad.SSHKeys = nil
	if _, err := p.Workspace(ctx, conn, bad); err == nil {
		t.Fatal("an ssh workspace without keys must be refused")
	}
	st, err := p.Workspace(ctx, conn, req)
	if err != nil || st.State != "running" {
		t.Fatalf("ensure: %+v %v", st, err)
	}
	_, hostPub, _ := provider.WorkspaceSSHHostKey(token)
	want, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hostPub))
	addr := fmt.Sprintf("127.0.0.1:%d", st.HostPort)
	dial := func(auth ssh.AuthMethod) (*ssh.Client, error) {
		var cl *ssh.Client
		var err error
		for i := 0; i < 40; i++ {
			cl, err = ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "workspace", Auth: []ssh.AuthMethod{auth},
				HostKeyCallback: ssh.FixedHostKey(want), Timeout: 5 * time.Second})
			if err == nil || strings.Contains(err.Error(), "unable to authenticate") {
				return cl, err
			}
			time.Sleep(250 * time.Millisecond)
		}
		return cl, err
	}
	runCmd := func(cl *ssh.Client, cmd string) string {
		s, err := cl.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		out, _ := s.CombinedOutput(cmd)
		return strings.TrimSpace(string(out))
	}
	cl, err := dial(ssh.PublicKeys(owner))
	if err != nil {
		t.Fatalf("owner login (host key pinned to the derived key): %v", err)
	}
	if out := runCmd(cl, "id -u; pwd; echo kept > notes.txt; command -v gcc git cmake gdb | wc -l"); out != "1000\n/home/workspace\n4" {
		t.Fatalf("session: %q", out)
	}
	// The environment that carried the host key is gone from the server process.
	if out := runCmd(cl, "cat /proc/1/environ | tr '\\0' '\\n' | grep -c AETH_SSH || true"); out != "0" {
		t.Fatalf("sshd environment still carries the keys: %q", out)
	}
	cl.Close()
	if _, err := dial(ssh.PublicKeys(stranger)); err == nil {
		t.Fatal("a key that is not the owner's must not log in")
	}
	if _, err := dial(ssh.Password(token)); err == nil {
		t.Fatal("password login must be refused")
	}
	if run(t, c, "alpine:3.20", names(name).net, nil, "ip route | grep -q default") == 0 {
		t.Fatal("no-egress workspace network has a default route")
	}
	// Stop and start: the home volume keeps the file.
	r := req
	r.Action = provider.WSStop
	if st, err := p.Workspace(ctx, conn, r); err != nil || st.State != "stopped" {
		t.Fatalf("stop: %+v %v", st, err)
	}
	if st, err = p.Workspace(ctx, conn, req); err != nil || st.State != "running" {
		t.Fatalf("restart: %+v %v", st, err)
	}
	addr = fmt.Sprintf("127.0.0.1:%d", st.HostPort)
	if cl, err = dial(ssh.PublicKeys(owner)); err != nil {
		t.Fatalf("login after restart: %v", err)
	}
	defer cl.Close()
	if out := runCmd(cl, "cat notes.txt"); out != "kept" {
		t.Fatalf("home volume: %q", out)
	}
}
