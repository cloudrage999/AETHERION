package forgejo

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveGitea runs the cycle against a real Gitea 1.22 (scripts/test-targets.sh git), whose
// REST API Forgejo shares. It is evidence for the shared API, not for Forgejo itself.
func TestLiveGitea(t *testing.T) {
	url := providertest.Env(t, "AETHER_TEST_GITEA_A", "scripts/test-targets.sh git")
	cycle(t, provider.Connection{ID: "g", Config: map[string]any{"url": url, "allow_http": true}, Secret: os.Getenv("AETHER_TEST_GITEA_A_TOKEN")}, "gitea")
}

// TestLiveForgejo runs the same cycle against a real Forgejo (scripts/test-targets.sh forgejo, CI).
func TestLiveForgejo(t *testing.T) {
	url := providertest.Env(t, "AETHER_TEST_FORGEJO", "scripts/test-targets.sh forgejo")
	cycle(t, provider.Connection{ID: "f", Config: map[string]any{"url": url, "allow_http": true}, Secret: os.Getenv("AETHER_TEST_FORGEJO_TOKEN")}, "forgejo")
}

func cycle(t *testing.T, cn provider.Connection, wantFlavor string) {
	p := New()
	providertest.Describe(t, p)
	if err := p.Health(t.Context(), cn); err != nil {
		t.Fatal(err)
	}
	bad := cn
	bad.Secret = "not-a-token"
	providertest.AuthRefused(t, p, bad)
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	og := "aeth-org-" + sfx

	providertest.Refused(t, p, cn, "forgejo.create_repo", map[string]any{"owner": "no-such-org-" + sfx, "name": "svc"})
	providertest.Cycle(t, p, cn, "forgejo.create_org", map[string]any{"name": og}, provider.Verified)
	providertest.Refused(t, p, cn, "forgejo.create_org", map[string]any{"name": og, "visibility": "public"}) // exists, private
	limited := provider.Connection{ID: "l", Config: map[string]any{"url": cn.Config["url"], "allow_http": true, "orgs": []any{"other"}}, Secret: cn.Secret}
	providertest.Refused(t, p, limited, "forgejo.create_repo", map[string]any{"owner": og, "name": "svc"})

	providertest.Cycle(t, p, cn, "forgejo.create_repo", map[string]any{"owner": og, "name": "svc", "description": "service"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "forgejo.create_repo", map[string]any{"owner": og, "name": "svc"}); !pl.Noop {
		t.Fatal("existing repository is not a noop")
	}
	if pl := providertest.Plan(t, p, cn, "forgejo.create_repo", map[string]any{"owner": og, "name": "web", "private": false}); len(pl.Warnings) != 1 {
		t.Fatalf("public repository not flagged: %+v", pl)
	}
	rule := map[string]any{"owner": og, "name": "svc", "branch": "main", "required_approvals": 2, "status_checks": []any{"ci/build"}}
	providertest.Cycle(t, p, cn, "forgejo.set_branch_protection", rule, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "forgejo.set_branch_protection", rule); !pl.Noop {
		t.Fatal("same rule is not a noop")
	}
	rule["required_approvals"] = 1
	pl, _ := providertest.Cycle(t, p, cn, "forgejo.set_branch_protection", rule, provider.Verified)
	if pl.Facts["previous_rule"] == nil {
		t.Fatal("previous rule not recorded")
	}
	if pl := providertest.Plan(t, p, cn, "forgejo.remove_branch_protection", map[string]any{"owner": og, "name": "svc", "branch": "main"}); len(pl.Warnings) != 1 {
		t.Fatalf("unprotecting the default branch not flagged: %+v", pl)
	}

	obs, n := providertest.Discover(t, p, cn)
	if n["forgejo.server"] != 1 || n["forgejo.org"] < 1 || n["forgejo.repository"] < 1 {
		t.Fatalf("discovery %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "forgejo.server" && e.Attrs["flavor"] != wantFlavor {
			t.Fatalf("flavor %v, want %s", e.Attrs["flavor"], wantFlavor)
		}
		if e.Type == "forgejo.repository" && e.Name == og+"/svc" && e.Attrs["default_branch_protected"] != true {
			t.Fatalf("protection not discovered: %v", e.Attrs)
		}
	}
	providertest.Cycle(t, p, cn, "forgejo.remove_branch_protection", map[string]any{"owner": og, "name": "svc", "branch": "main"}, provider.Verified)
	providertest.Cycle(t, p, cn, "forgejo.archive_repo", map[string]any{"owner": og, "name": "svc", "archived": true}, provider.Verified)
	providertest.Refused(t, p, cn, "forgejo.archive_repo", map[string]any{"owner": og, "name": "missing"})
}
