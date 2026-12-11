package restic

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

const testPassword = "aeth-restic-test-pw"

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	for _, c := range []map[string]any{{"repository": "relative/path"}, {"repository": "/var/backups"}, {"repository": "/a/../b", "allow_local_repository": true}, {"repository": "ftp://x"}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	if err := p.ValidateConfig(map[string]any{"repository": "s3:http://127.0.0.1:8333/bucket/repo"}); err != nil {
		t.Fatal(err)
	}
	if _, err := retention(map[string]any{}); err == nil {
		t.Fatal("empty retention accepted")
	}
}

// backup creates a snapshot with the restic CLI directly; AETHERION itself does not run backups.
func backup(t *testing.T, p *Provider, env []string, dir, host string, files int) {
	t.Helper()
	for i := 0; i < files; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d-%d.txt", time.Now().UnixNano(), i)), []byte(strings.Repeat("aetherion ", 100+i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(p.Binary, "--no-cache", "backup", "--host", host, "--tag", "aeth", dir)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restic backup: %v\n%s", err, out)
	}
}

func run(t *testing.T, conn provider.Connection) {
	p := New()
	ctx := context.Background()
	r, err := p.open(conn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.run(ctx, "init"); err != nil {
		t.Fatalf("init: %v", err)
	}
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	wrong := conn
	if strings.HasPrefix(conn.Secret, "{") {
		wrong.Secret = strings.Replace(conn.Secret, testPassword, "nope-nope", 1)
	} else {
		wrong.Secret = "nope-nope"
	}
	if err := p.Health(ctx, wrong); err == nil || provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("wrong password: %v", err)
	}
	src := t.TempDir()
	for i := 0; i < 4; i++ {
		backup(t, p, r.env, src, "web-1", 2)
	}
	backup(t, p, r.env, src, "db-1", 1)

	obs, n := providertest.Discover(t, p, conn)
	if n["restic.repository"] != 1 || n["restic.snapshot"] != 5 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if strings.Contains(fmt.Sprint(e.Name, e.Attrs, e.ProviderRef), testPassword) {
			t.Fatal("password leaked into discovery")
		}
	}

	providertest.Cycle(t, p, conn, "restic.check", map[string]any{"read_data_subset": "50%"}, provider.Verified)
	_, vr := providertest.Cycle(t, p, conn, "restic.restore_test", map[string]any{}, provider.Verified)
	if !strings.Contains(vr.Checks[0].Detail, "files") {
		t.Fatalf("restore test: %+v", vr)
	}
	left, _ := filepath.Glob(filepath.Join(os.TempDir(), "aetherion-restic-restore-*"))
	if len(left) != 0 {
		t.Fatalf("scratch directories left behind: %v", left)
	}

	providertest.Refused(t, p, conn, "restic.forget", map[string]any{})
	params := map[string]any{"keep_last": 2, "host": "web-1", "prune": true}
	pl := providertest.Plan(t, p, conn, "restic.forget", params)
	if rm := pl.Facts["remove"].([]string); len(rm) != 2 || len(pl.Facts["keep"].([]string)) != 2 || pl.Noop {
		t.Fatalf("plan: %+v", pl.Facts)
	}
	providertest.Cycle(t, p, conn, "restic.forget", params, provider.Verified)
	if _, n := providertest.Discover(t, p, conn); n["restic.snapshot"] != 3 {
		t.Fatalf("after forget: %v", n)
	}
	if pl := providertest.Plan(t, p, conn, "restic.forget", params); !pl.Noop {
		t.Fatal("re-applying retention must be a noop")
	}
}

func TestLiveResticLocal(t *testing.T) {
	if _, err := exec.LookPath(New().Binary); err != nil {
		t.Skip("SKIPPED: restic binary not installed (AETHER_RESTIC_BIN)")
	}
	repo := filepath.Join(t.TempDir(), "repo")
	run(t, provider.Connection{ID: "rl", Config: map[string]any{"repository": repo, "allow_local_repository": true}, Secret: testPassword})
}

func TestLiveResticS3(t *testing.T) {
	if _, err := exec.LookPath(New().Binary); err != nil {
		t.Skip("SKIPPED: restic binary not installed (AETHER_RESTIC_BIN)")
	}
	base := providertest.Env(t, "AETHER_TEST_S3", "scripts/test-targets.sh data")
	repo := fmt.Sprintf("s3:%s/aeth-restic/repo-%d", base, time.Now().UnixNano())
	secret := fmt.Sprintf(`{"password": %q, "secret_key": %q}`, testPassword, os.Getenv("AETHER_TEST_S3_SECRET"))
	run(t, provider.Connection{ID: "rs3", Config: map[string]any{"repository": repo, "access_key": os.Getenv("AETHER_TEST_S3_KEY")}, Secret: secret})
}
