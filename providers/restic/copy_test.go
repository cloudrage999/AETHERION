package restic

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveResticCopy moves snapshots from a local repository to a new S3 repository
// (SeaweedFS) with a different password, adds a backup and copies again, and verifies by
// snapshot id and tree with restic check on the target (CAP-MIG-032).
func TestLiveResticCopy(t *testing.T) {
	p := New()
	if _, err := exec.LookPath(p.Binary); err != nil {
		t.Skip("SKIPPED: restic binary not installed (AETHER_RESTIC_BIN)")
	}
	base := providertest.Env(t, "AETHER_TEST_S3", "scripts/test-targets.sh data")
	ctx := context.Background()
	repo := filepath.Join(t.TempDir(), "repo")
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "RESTIC_REPOSITORY=" + repo, "RESTIC_PASSWORD=" + testPassword}
	if out, err := (&exec.Cmd{Path: mustLook(t, p.Binary), Args: []string{p.Binary, "init"}, Env: env}).CombinedOutput(); err != nil {
		t.Fatalf("init: %v %s", err, out)
	}
	data := t.TempDir()
	backup(t, p, env, data, "db-1", 3)
	backup(t, p, env, data, "db-1", 2)
	src := provider.Connection{Config: map[string]any{"repository": repo, "allow_local_repository": true}, Secret: testPassword}
	dst := provider.Connection{Config: map[string]any{"repository": fmt.Sprintf("s3:%s/aeth-restic/moved-%d", base, time.Now().UnixNano()), "access_key": os.Getenv("AETHER_TEST_S3_KEY")},
		Secret: fmt.Sprintf(`{"password": "another-long-password", "secret_key": %q}`, os.Getenv("AETHER_TEST_S3_SECRET"))}
	if _, err := p.Copy(ctx, src, src); err == nil {
		t.Fatal("same repository must be refused")
	}
	out, err := p.Copy(ctx, src, dst)
	if err != nil || len(out) != 2 || out[0].Status != "copied" || out[1].Status != "copied" {
		t.Fatalf("first copy: %+v %v", out, err)
	}
	backup(t, p, env, data, "db-1", 1)
	out, err = p.Copy(ctx, src, dst)
	if err != nil || len(out) != 3 || out[0].Status != "unchanged" || out[2].Status != "copied" {
		t.Fatalf("second copy: %+v %v", out, err)
	}
	v, err := p.VerifyCopy(ctx, src, dst, "50%")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range v {
		if o.Status != "match" || o.TargetID == o.ID {
			t.Fatalf("verify: %+v", v)
		}
	}
	// The copy opens with the target's own password only.
	if err := p.Health(ctx, provider.Connection{Config: dst.Config, Secret: fmt.Sprintf(`{"password": %q, "secret_key": %q}`, testPassword, os.Getenv("AETHER_TEST_S3_SECRET"))}); err == nil {
		t.Fatal("the source password must not open the target")
	}
}

func mustLook(t *testing.T, bin string) string {
	p, err := exec.LookPath(bin)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
