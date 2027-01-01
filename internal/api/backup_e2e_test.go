package api_test

// Tested platform backup and restore procedure (CAP-KRN-029): scripts/backup.sh and
// scripts/restore.sh round-trip a live installation; the restored platform serves the same
// data and its audit log, change ledger and evidence still verify.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/app"
	"github.com/aetherion/aetherion/internal/platform/db"
)

func TestPlatformBackupRestore(t *testing.T) {
	if _, err := exec.LookPath("pg_dump"); err != nil {
		t.Skip("pg_dump not installed")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)["connection"].(map[string]any)["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+sim, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	cid := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
		"params": map[string]any{"deployment": "search", "replicas": 4}}, 201)["id"].(string)
	c := e.waitTerminal(tok, "acme", cid)
	if c["status"] != "succeeded" {
		t.Fatalf("change: %v", c["status"])
	}
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "kept", "value": "restore-me"}, 201)["ref"].(string)

	// A change whose apply step waits for a worker while the backup is taken.
	waiting := scaleCheckout(e, tok, sim, "development", 6, nil)
	e.drive(func() bool { return e.changeStatus(tok, "acme", waiting) == "executing" })

	dir := t.TempDir()
	run := func(want int, name string, args ...string) string {
		cmd := exec.Command("../../scripts/"+name, args...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != want {
			t.Fatalf("%s: exit %d want %d\n%s", name, code, want, out.String())
		}
		return out.String()
	}
	src := e.srv.Cfg.DatabaseURL
	run(0, "backup.sh", src, e.srv.Cfg.BlobDir, filepath.Join(dir, "bk"))

	// A tampered backup is refused.
	tampered := filepath.Join(dir, "bad")
	_ = exec.Command("cp", "-r", filepath.Join(dir, "bk"), tampered).Run()
	f, _ := os.OpenFile(filepath.Join(tampered, "blobs.tar"), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.Write([]byte("x"))
	f.Close()

	u, _ := url.Parse(src)
	target := strings.TrimPrefix(u.Path, "/") + "_restored"
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+target+" WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+target); err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + target
	dst := u.String()
	blobs := filepath.Join(dir, "restored-blobs")
	run(2, "restore.sh", tampered, dst, blobs)
	out := run(0, "restore.sh", filepath.Join(dir, "bk"), dst, blobs)
	if !strings.Contains(out, "restore complete: 1 organizations") {
		t.Fatalf("restore: %s", out)
	}
	run(3, "restore.sh", filepath.Join(dir, "bk"), dst, blobs) // never over existing data

	// Boot a control plane on the restored database and blob store.
	d, err := db.Open(ctx, dst, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cfg := *e.srv.Cfg
	cfg.DatabaseURL, cfg.BlobDir = dst, blobs
	srv, err := app.Build(&cfg, d, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	r := &env{t: t, srv: srv, ts: ts, ctx: ctx}
	// The step may have run between the backup and the disaster: nobody gets it again, and the
	// verifier is asked what became of it. Sign-ins from before the backup are over.
	r.do("GET", "/api/v1/me", tok, nil, 401)
	if j, err := srv.Engine.Claim(ctx, []string{"changes"}, "w1", time.Minute); err != nil || (j != nil && j.Kind == "change.apply") {
		t.Fatalf("the apply step must not run again: %v %v", j, err)
	}
	rt := r.login(adminEmail, adminPass)
	if w := r.do("GET", o+"/changes/"+waiting, rt, nil, 200); w["status"] != "verifying" || w["execution"] != "unknown" {
		t.Fatalf("change in flight at the backup: %v %v", w["status"], w["execution"])
	}
	got := r.do("GET", o+"/changes/"+cid, rt, nil, 200)
	if got["status"] != "succeeded" || got["evidence_id"] != c["evidence_id"] {
		t.Fatalf("restored change: %v", got["status"])
	}
	if v := r.do("GET", o+"/audit/verify", rt, nil, 200); v["valid"] != true {
		t.Fatalf("restored audit chain: %v", v)
	}
	if v := r.do("GET", o+"/change-ledger/verify", rt, nil, 200); v["valid"] != true || v["entries"].(float64) < 5 {
		t.Fatalf("restored ledger: %v", v)
	}
	ev := r.do("GET", o+"/evidence/"+c["evidence_id"].(string), rt, nil, 200)
	if ev["integrity"].(map[string]any)["valid"] != true {
		t.Fatalf("restored evidence must verify: %v", ev["integrity"])
	}
	// The secret is still readable with the same master key.
	sec, err := srv.Secrets.Resolve(ctx, mustOrgID(r, rt, "acme"), ref)
	if err != nil || sec != "restore-me" {
		t.Fatalf("secret after restore: %q %v", sec, err)
	}
}
