package api_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBackupRepoMigration moves restic snapshots from a local repository to a new S3
// repository (SeaweedFS) through the API: the target is created on the first pass, a new
// backup needs another pass before cutover, verification matches trees and checks the
// target, and cutover takes a second person (CAP-MIG-032).
func TestBackupRepoMigration(t *testing.T) {
	bin := os.Getenv("AETHER_RESTIC_BIN")
	s3 := os.Getenv("AETHER_TEST_S3")
	if bin == "" || s3 == "" {
		t.Skip("restic or S3 not configured (AETHER_RESTIC_BIN, scripts/test-targets.sh data)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	repo := filepath.Join(t.TempDir(), "repo")
	data := t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "RESTIC_REPOSITORY=" + repo, "RESTIC_PASSWORD=old-long-password"}
	restic := func(args ...string) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"--no-cache"}, args...)...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("restic %v: %v %s", args, err, out)
		}
	}
	backup := func(name string) {
		if err := os.WriteFile(filepath.Join(data, name), []byte(strings.Repeat(name, 500)), 0o600); err != nil {
			t.Fatal(err)
		}
		restic("backup", "--host", "db-1", data)
	}
	restic("init")
	backup("a")
	backup("b")

	secret := func(name, v string) string {
		return e.do("POST", o+"/secrets", tok, map[string]any{"name": name, "value": v}, 201)["ref"].(string)
	}
	conn := func(name string, cfg map[string]any, ref string) string {
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "restic", "secret_ref": ref, "config": cfg}, 201)["connection"])["id"].(string)
	}
	old := conn("old-backups", map[string]any{"repository": repo, "allow_local_repository": true}, secret("old-repo", "old-long-password"))
	nw := conn("s3-backups", map[string]any{"repository": fmt.Sprintf("s3:%s/aeth-restic/api-%d", s3, time.Now().UnixNano()), "access_key": os.Getenv("AETHER_TEST_S3_KEY")},
		secret("new-repo", fmt.Sprintf(`{"password": "new-long-password", "secret_key": %q}`, os.Getenv("AETHER_TEST_S3_SECRET"))))
	base := map[string]any{"name": "backups to object storage", "source_connection_id": old, "target_connection_id": nw}
	e.do("POST", o+"/backup-migrations", tok, merge(base, map[string]any{"repositories": []string{"x"}}), 400)
	path := o + "/backup-migrations/" + e.do("POST", o+"/backup-migrations", tok, base, 201)["id"].(string)
	wait := func(st string) map[string]any {
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", path, tok, nil, 200)
			s := cur["status"].(string)
			return s == st || s == "failed"
		})
		if cur["status"] != st {
			t.Fatalf("want %s: %v", st, cur)
		}
		return cur
	}
	e.do("POST", path+"/sync", tok, nil, 202)
	if c := m(m(wait("synced")["sync_result"])["counts"]); c["copied"] != float64(2) {
		t.Fatalf("first sync: %v", c)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")

	backup("c") // backups keep running on the old repository
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("synced")["verification"]); m(v["counts"])["missing"] != float64(1) {
		t.Fatalf("verification after a new backup: %v", v)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "move"}, 409)
	e.do("POST", path+"/sync", tok, nil, 202)
	if c := m(m(wait("synced")["sync_result"])["counts"]); c["copied"] != float64(1) || c["unchanged"] != float64(2) {
		t.Fatalf("second sync: %v", c)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("verified")["verification"]); m(v["counts"])["match"] != float64(3) {
		t.Fatalf("final verification: %v", v)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "point backup jobs at S3"}, 200)
	e.do("POST", o+"/members", tok, map[string]any{"email": "otto@example.test", "display_name": "Otto", "role": "approver", "password": "otto-long-password"}, 201)
	otto := e.login("otto@example.test", "otto-long-password")
	if done := e.do("POST", path+"/cutover/decision", otto, map[string]any{"approve": true}, 200); done["status"] != "cut_over" || done["kind"] != "restic" {
		t.Fatalf("cutover: %v", done)
	}
	// Secrets never appear in results.
	if b := fmt.Sprint(e.do("GET", path, tok, nil, 200)); strings.Contains(b, "long-password") || strings.Contains(b, os.Getenv("AETHER_TEST_S3_SECRET")) {
		t.Fatal("a secret leaked into the migration record")
	}
}
