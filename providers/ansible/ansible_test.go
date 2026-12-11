package ansible

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	for _, c := range []map[string]any{
		{"hosts": []any{"h1"}, "user": "aeth"},
		{"hosts": []any{"h1;rm"}, "user": "aeth", "known_hosts": "x"},
		{"hosts": []any{"h1"}, "user": "Root!", "known_hosts": "x"},
		{"hosts": []any{}, "user": "aeth", "known_hosts": "x"},
	} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	hs := map[string]bool{"h1": true}
	for _, pb := range []string{
		"- hosts: all\n  tasks:\n    - command: id\n      delegate_to: localhost\n",
		"- hosts: all\n  tasks:\n    - local_action: command id\n",
		"- hosts: all\n  roles: [x]\n",
		"- hosts: all\n  tasks:\n    - debug: msg=\"{{ lookup('file', '/etc/passwd') }}\"\n",
		"- hosts: all\n  tasks:\n    - copy: src=/etc/passwd dest=/tmp/x\n",
		"- hosts: all\n  tasks:\n    - script: x.sh\n",
		"- hosts: localhost\n  tasks:\n    - command: id\n",
		"- import_playbook: other.yml\n",
		"not: [valid",
	} {
		if _, err := checkPlaybook(pb, hs); err == nil {
			t.Errorf("accepted:\n%s", pb)
		}
	}
	if _, err := checkPlaybook("- hosts: all\n  tasks:\n    - copy: {content: hi, dest: /tmp/x}\n    - copy: {src: /a, dest: /b, remote_src: true}\n", hs); err != nil {
		t.Errorf("refused a safe playbook: %v", err)
	}
}

func TestLiveAnsible(t *testing.T) {
	addr := providertest.Env(t, "AETHER_TEST_ANSIBLE_ADDR", "scripts/test-targets.sh ansible")
	hostKey, err := os.ReadFile(providertest.Env(t, "AETHER_TEST_ANSIBLE_HOST_KEY", "scripts/test-targets.sh ansible"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(os.Getenv("AETHER_TEST_ANSIBLE_KEY"))
	if err != nil {
		t.Fatalf("AETHER_TEST_ANSIBLE_KEY: %v", err)
	}
	h, port, _ := strings.Cut(addr, ":")
	known := "[" + h + "]:" + port + " " + strings.TrimSpace(string(hostKey))
	conn := provider.Connection{ID: "ans", Secret: string(key), Config: map[string]any{"hosts": []any{addr}, "user": "aeth", "known_hosts": known, "become": true}}
	p := New()
	if err := p.Health(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	if _, n := providertest.Discover(t, p, conn); n["ansible.host"] != 1 {
		t.Fatalf("discovered %v", n)
	}

	// A wrong pinned key is refused rather than accepted on first use.
	bad := conn
	bad.Config = map[string]any{"hosts": []any{addr}, "user": "aeth", "known_hosts": "[" + h + "]:" + port + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0sZyK0P5tX8cS3L8x4w2N9m2s3b5qK9uN3J2kq8xL"}
	if err := p.Health(context.Background(), bad); err == nil {
		t.Fatal("host key mismatch accepted")
	}

	marker := "/etc/aetherion-" + strings.ReplaceAll(t.Name(), "/", "-")
	pb := "- hosts: all\n  tasks:\n    - name: write marker\n      copy:\n        dest: " + marker + "\n        content: \"{{ greeting }}\\n\"\n        mode: \"0644\"\n"
	params := map[string]any{"playbook": pb, "extra_vars": map[string]any{"greeting": "hello from aetherion"}}
	cleanup := map[string]any{"playbook": "- hosts: all\n  tasks:\n    - file: {path: " + marker + ", state: absent}\n"}
	defer p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "ansible.run_playbook", Params: cleanup})

	pl, vr := providertest.Cycle(t, p, conn, "ansible.run_playbook", params, provider.Verified)
	if pl.Noop || len(pl.Changes) != 1 || !strings.Contains(pl.Changes[0].ProviderRef, "write marker") {
		t.Fatalf("plan: %+v", pl.Changes)
	}
	_ = vr
	if again := providertest.Plan(t, p, conn, "ansible.run_playbook", params); !again.Noop {
		t.Fatalf("second plan not a noop: %+v", again.Changes)
	}
	// Drift: a different value means verification of the original request fails.
	if _, err := p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "ansible.run_playbook", Params: map[string]any{"playbook": pb, "extra_vars": map[string]any{"greeting": "drift"}}}); err != nil {
		t.Fatal(err)
	}
	if vr, err := p.Verify(context.Background(), conn, provider.ChangeRequest{Operation: "ansible.run_playbook", Params: params}); err != nil || vr.Outcome != provider.VerifyFailed {
		t.Fatalf("drift verify: %+v %v", vr, err)
	}
	// A failing task fails the apply with the task named.
	_, err = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "ansible.run_playbook", Params: map[string]any{"playbook": "- hosts: all\n  tasks:\n    - name: must fail\n      command: /bin/false\n"}})
	if err == nil || !strings.Contains(err.Error(), "must fail") {
		t.Fatalf("failing task: %v", err)
	}
	providertest.Refused(t, p, conn, "ansible.run_playbook", map[string]any{"playbook": "- hosts: all\n  tasks:\n    - local_action: command id\n"})
}
