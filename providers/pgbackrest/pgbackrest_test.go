package pgbackrest

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	hk := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0sZyK0P5tX8cS3L8x4w2N9m2s3b5qK9uN3J2kq8xL"
	for _, c := range []map[string]any{{"host": "h", "user": "u"}, {"host": "h", "user": "u", "host_key": hk, "run_as": "Bad User"},
		{"host": "h", "user": "u", "host_key": hk, "pgbackrest_path": "pgbackrest; id"}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	for _, r := range []provider.ChangeRequest{{Operation: "pgbackrest.backup", Params: map[string]any{"stanza": "main", "type": "snapshot"}},
		{Operation: "pgbackrest.backup", Params: map[string]any{"stanza": "main --repo=2", "type": "full"}}} {
		if _, _, err := params(r); err == nil {
			t.Errorf("%v accepted", r.Params)
		}
	}
}

func TestLivePgBackRest(t *testing.T) {
	addr := providertest.Env(t, "AETHER_TEST_PGBACKREST_ADDR", "scripts/test-targets.sh pgbackrest")
	hk, err := os.ReadFile(providertest.Env(t, "AETHER_TEST_PGBACKREST_HOST_KEY", "scripts/test-targets.sh pgbackrest"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(providertest.Env(t, "AETHER_TEST_SSH_CLIENT_KEY", "scripts/test-targets.sh pgbackrest"))
	if err != nil {
		t.Fatal(err)
	}
	h, ps, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(ps)
	conn := provider.Connection{ID: "pgbr", Secret: string(key), Config: map[string]any{"host": h, "port": port, "user": "aeth", "host_key": string(hk), "run_as": "postgres"}}
	p := New()
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	providertest.Refused(t, p, conn, "pgbackrest.backup", map[string]any{"stanza": "nope", "type": "full"})
	providertest.Cycle(t, p, conn, "pgbackrest.check", map[string]any{"stanza": "main"}, provider.Verified)

	full, _ := providertest.Cycle(t, p, conn, "pgbackrest.backup", map[string]any{"stanza": "main", "type": "full"}, provider.Verified)
	if len(full.Warnings) == 0 || full.Exact {
		t.Fatalf("full plan should warn about retention and be approximate: %+v", full)
	}
	diff, _ := providertest.Cycle(t, p, conn, "pgbackrest.backup", map[string]any{"stanza": "main", "type": "diff"}, provider.Verified)
	base, _ := diff.Facts["based_on"].(string)
	if !strings.HasSuffix(base, "F") {
		t.Fatalf("diff based on %v", diff.Facts)
	}
	incr, _ := providertest.Cycle(t, p, conn, "pgbackrest.backup", map[string]any{"stanza": "main", "type": "incr"}, provider.Verified)
	if b, _ := incr.Facts["based_on"].(string); !strings.HasSuffix(b, "D") {
		t.Fatalf("incr based on %v", incr.Facts)
	}
	// The newest set is incremental now, so verifying a request for a differential backup fails.
	if vr, err := p.Verify(ctx, conn, provider.ChangeRequest{Operation: "pgbackrest.backup", Params: map[string]any{"stanza": "main", "type": "diff"}}); err != nil || vr.Outcome != provider.VerifyFailed {
		t.Fatalf("type mismatch verified: %+v %v", vr, err)
	}
	_, n := providertest.Discover(t, p, conn)
	if n["pgbackrest.stanza"] != 1 || n["pgbackrest.backup"] < 3 {
		t.Fatalf("discovered %v", n)
	}
	// A changed host key is refused.
	bad := conn
	bad.Config = map[string]any{"host": h, "port": port, "user": "aeth", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk0sZyK0P5tX8cS3L8x4w2N9m2s3b5qK9uN3J2kq8xL"}
	if err := p.Health(ctx, bad); err == nil {
		t.Fatal("host key mismatch accepted")
	}
}
