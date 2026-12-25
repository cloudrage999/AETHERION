package woodpecker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

const workflow = `skip_clone: true
when:
  - event: manual
steps:
  - name: greet
    image: alpine:3.20
    commands:
      - echo "hello $GREETING from aetherion"
      - test "$FAIL" != "true"
`

// TestLiveWoodpecker runs against Woodpecker 3 with a Gitea forge and a Docker agent.
func TestLiveWoodpecker(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_WOODPECKER", "scripts/test-targets.sh woodpecker")
	gitea := providertest.Env(t, "AETHER_TEST_GITEA_A", "scripts/test-targets.sh git")
	gtok := os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	conn := provider.Connection{ID: "wp", Config: map[string]any{"url": base, "allow_http": true}, Secret: os.Getenv("AETHER_TEST_WOODPECKER_TOKEN")}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	bad := conn
	bad.Secret = "not-a-token"
	providertest.AuthRefused(t, p, bad)

	// A repository with a manual workflow on the forge.
	name := fmt.Sprintf("wp%d", time.Now().UnixNano()%1e8)
	gcall := func(method, path string, body any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, gitea+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "token "+gtok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %v %v", method, path, err, resp)
		}
		resp.Body.Close()
	}
	gcall("POST", "/api/v1/user/repos", map[string]any{"name": name, "auto_init": true, "default_branch": "main"})
	gcall("POST", "/api/v1/repos/aeth/"+name+"/contents/.woodpecker.yaml", map[string]any{"content": base64.StdEncoding.EncodeToString([]byte(workflow)), "message": "ci"})
	full := "aeth/" + name

	providertest.Refused(t, p, conn, "woodpecker.activate_repo", map[string]any{"repo": "no-slash"})
	providertest.Refused(t, p, conn, "woodpecker.run_pipeline", map[string]any{"repo": full}) // not active yet
	pl, _ := providertest.Cycle(t, p, conn, "woodpecker.activate_repo", map[string]any{"repo": full}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "woodpecker.activate_repo", map[string]any{"repo": full}); !pl.Noop {
		t.Fatal("an active repository is a noop")
	}
	providertest.Refused(t, p, conn, "woodpecker.run_pipeline", map[string]any{"repo": full, "variables": map[string]any{"bad-name": 1}})
	providertest.Refused(t, p, conn, "woodpecker.run_pipeline", map[string]any{"repo": full, "branch": "../x"})
	providertest.Cycle(t, p, conn, "woodpecker.run_pipeline", map[string]any{"repo": full, "variables": map[string]any{"GREETING": "hi"}, "wait_minutes": 5}, provider.Verified)
	// A failing pipeline fails the apply.
	if _, err := p.Apply(ctx, conn, provider.ChangeRequest{Operation: "woodpecker.run_pipeline", Params: map[string]any{"repo": full, "variables": map[string]any{"FAIL": "true"}, "wait_minutes": 5}}); err == nil {
		t.Fatal("a failing pipeline must fail the apply")
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["woodpecker.server"] != 1 || n["woodpecker.repo"] < 1 || n["woodpecker.pipeline"] < 2 || n["woodpecker.agent"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "woodpecker.repo" && e.Name == full && e.ObservedState["last_status"] != "failure" {
			t.Fatalf("repo state: %v", e.ObservedState)
		}
	}
}
