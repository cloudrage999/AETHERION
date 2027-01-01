package api_test

// File and object storage migration end to end (CAP-MIG-022): a directory tree moves from an
// SFTP server to an S3 bucket through workers. The first pass copies everything; while the
// source stays in use, a second pass copies only new and resized files, and verification by
// SHA-256 on both sides catches a same-size edit that size comparison cannot see. Cutover is
// refused until every file matches and needs a second person; the source is left untouched.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/s3"
	"github.com/aetherion/aetherion/providers/sftp"
)

func TestTreeMigration(t *testing.T) {
	sshAddr, s3ep := os.Getenv("AETHER_TEST_SSH_ADDR"), os.Getenv("AETHER_TEST_S3")
	if sshAddr == "" || s3ep == "" {
		t.Skip("SFTP and S3 targets not configured (scripts/test-targets.sh)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ctx := context.Background()
	key, err := os.ReadFile(os.Getenv("AETHER_TEST_SSH_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	hk, err := os.ReadFile(os.Getenv("AETHER_TEST_SSH_HOST_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	connect := func(name, prov, secret string, cfg map[string]any) string {
		ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-secret", "value": secret}, 201)["ref"].(string)
		id := m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": prov, "discover": true, "config": cfg, "secret_ref": ref}, 201)["connection"])["id"].(string)
		e.drive(func() bool {
			return m(e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"])["status"] == "connected"
		})
		return id
	}
	id := fmt.Sprint(time.Now().UnixNano() % 1e9)
	host, port, _ := strings.Cut(sshAddr, ":")
	sftpCfg := map[string]any{"host": host, "port": atoiT(t, port), "user": os.Getenv("AETHER_TEST_SSH_USER"), "host_key": string(hk), "root": "/config"}
	s3Secret := `{"access_key":"` + os.Getenv("AETHER_TEST_S3_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_S3_SECRET") + `"}`
	srcConn := connect("old-files", "sftp", string(key), sftpCfg)
	dstConn := connect("new-objects", "s3", s3Secret, map[string]any{"endpoint": s3ep})
	bucket := "aeth-mig-" + id
	c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": dstConn, "operation": "s3.create_bucket", "params": map[string]any{"bucket": bucket}}, 201)
	if st := e.waitTerminal(tok, "acme", c["id"].(string))["status"]; st != "succeeded" {
		t.Fatalf("bucket: %v", st)
	}
	src, err := sftp.New().OpenFiles(ctx, provider.Connection{Config: sftpCfg, Secret: string(key)})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := s3.New().OpenFiles(ctx, provider.Connection{Config: map[string]any{"endpoint": s3ep}, Secret: s3Secret})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	dir := "share" + id
	put := func(p string, b []byte) {
		w, err := src.Create(ctx, dir+"/"+p, 0, int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	blob := make([]byte, 700<<10+3)
	_, _ = rand.Read(blob)
	files := map[string][]byte{"index.txt": []byte("version 1"), "docs/a.md": []byte("# A"), "docs/deep/b.bin": blob, "empty": {}}
	for p, b := range files {
		put(p, b)
	}

	// The S3 test endpoint is plain HTTP: refused while the organization requires encryption.
	in := map[string]any{"name": "share to objects", "source_connection_id": srcConn, "source_dir": dir, "target_connection_id": dstConn, "target_dir": bucket + "/share",
		"allow_unencrypted": true}
	e.do("POST", o+"/tree-migrations", tok, in, 403)
	e.do("PUT", o+"/transfer-settings", tok, map[string]any{"require_encryption": false}, 200)
	e.do("POST", o+"/tree-migrations", tok, map[string]any{"name": "x", "source_connection_id": srcConn, "source_dir": dir, "target_connection_id": srcConn, "target_dir": dir + "/copy"}, 400)
	e.do("POST", o+"/tree-migrations", tok, map[string]any{"name": "x", "source_connection_id": srcConn, "source_dir": "../etc", "target_connection_id": dstConn, "target_dir": bucket}, 400)
	tm := e.do("POST", o+"/tree-migrations", tok, in, 201)
	mid := tm["id"].(string)
	path := o + "/tree-migrations/" + mid
	e.do("POST", path+"/verify", tok, nil, 409) // nothing copied yet

	wait := func(want string) map[string]any {
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", path, tok, nil, 200)
			if cur["status"] == "failed" {
				t.Fatalf("migration failed: %v", cur["error"])
			}
			return cur["status"] == want
		})
		return cur
	}
	pass := func() map[string]any {
		e.do("POST", path+"/sync", tok, nil, 202)
		return wait("copied")
	}
	verify := func() map[string]any {
		e.do("POST", path+"/verify", tok, nil, 202)
		return m(wait("verified")["verification"])
	}
	// Pass 1: everything is new.
	cur := pass()
	inv := m(cur["inventory"])
	if inv["new"] != float64(4) || inv["source_files"] != float64(4) || m(cur["files"])["copied"] != float64(4) {
		t.Fatalf("first pass: %v %v", inv, cur["files"])
	}
	if v := verify(); v["matched"] != float64(4) || v["mismatched"] != float64(0) {
		t.Fatalf("first verification: %v", v)
	}
	// The source keeps changing: a new file, a resized file and a same-size edit.
	put("docs/new.txt", []byte("added later"))
	put("docs/a.md", []byte("# A, longer now"))
	put("index.txt", []byte("version 2")) // same size as "version 1"
	cur = pass()
	inv = m(cur["inventory"])
	if inv["new"] != float64(1) || inv["changed"] != float64(1) || inv["unchanged"] != float64(3) {
		t.Fatalf("second pass inventory: %v", inv)
	}
	// Two files copied in this pass; the three unchanged ones keep their first-pass copy.
	if fl := e.do("GET", path+"/files?state=copied", tok, nil, 200)["items"].([]any); len(fl) != 5 {
		t.Fatalf("copied files: %v", fl)
	}
	// Size comparison cannot see the same-size edit; hashing both sides does.
	v := verify()
	if v["mismatched"] != float64(1) {
		t.Fatalf("second verification: %v", v)
	}
	bad := e.do("GET", path+"/files?state=mismatch", tok, nil, 200)["items"].([]any)
	if len(bad) != 1 || m(bad[0])["path"] != "index.txt" {
		t.Fatalf("mismatched files: %v", bad)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "switch clients"}, 409)
	cur = pass()
	if m(cur["inventory"])["unchanged"] != float64(4) {
		t.Fatalf("third pass: %v", cur["inventory"])
	}
	if v := verify(); v["matched"] != float64(5) || v["mismatched"] != float64(0) || v["errors"] != float64(0) {
		t.Fatalf("final verification: %v", v)
	}
	// Cutover: requested by one person, decided by another.
	e.do("POST", path+"/cutover", tok, map[string]any{}, 400)
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "switch clients"}, 200)
	e.do("POST", path+"/cutover/decision", tok, map[string]any{"approve": true}, 403)
	e.do("POST", o+"/members", tok, map[string]any{"email": "tara@example.test", "display_name": "Tara", "role": "approver", "password": "tara-long-password"}, 201)
	tara := e.login("tara@example.test", "tara-long-password")
	e.do("POST", path+"/sync", tok, nil, 409)
	execSQL(e, `UPDATE tree_migrations SET verification=verification||jsonb_build_object('at', now()-interval '2 hours')`)
	e.do("POST", path+"/cutover/decision", tara, map[string]any{"approve": true}, 409) // verified too long ago
	execSQL(e, `UPDATE tree_migrations SET verification=verification||jsonb_build_object('at', now())`)
	done := e.do("POST", path+"/cutover/decision", tara, map[string]any{"approve": true, "note": "checked the report"}, 200)
	if done["status"] != "cut_over" || done["evidence_id"] == nil {
		t.Fatalf("cutover: %v", done)
	}
	// The target holds the current source content; the source is untouched.
	want := map[string][]byte{"index.txt": []byte("version 2"), "docs/a.md": []byte("# A, longer now"), "docs/deep/b.bin": blob, "empty": {}, "docs/new.txt": []byte("added later")}
	for p, b := range want {
		for _, side := range []struct {
			fs provider.FileSession
			p  string
		}{{dst, bucket + "/share/" + p}, {src, dir + "/" + p}} {
			rc, err := side.fs.Open(ctx, side.p, 0)
			if err != nil {
				t.Fatalf("%s: %v", side.p, err)
			}
			got, _ := io.ReadAll(rc)
			rc.Close()
			if !bytes.Equal(got, b) {
				t.Fatalf("%s: %d bytes, want %d", side.p, len(got), len(b))
			}
		}
	}
	if left, _ := dst.(provider.FileLister).List(ctx, bucket+"/share", 100); len(left) != 5 {
		t.Fatalf("target holds %d files (partial files left behind?): %v", len(left), left)
	}
	ev := e.do("GET", o+"/evidence/"+done["evidence_id"].(string), tok, nil, 200)
	if !strings.Contains(fmt.Sprint(ev), "manifest") {
		t.Fatalf("evidence: %v", ev)
	}
	if list := e.do("GET", o+"/tree-migrations", tok, nil, 200)["items"].([]any); len(list) != 1 {
		t.Fatalf("list: %v", list)
	}
}
