package api_test

// File and object store backups end to end (CAP-BDR-007): for SFTP, S3, WebDAV and SMB, a
// directory tree (nested folders, an empty file, binary data) is backed up through the
// backup service, verified by an automatic restore test that compares every file's size and
// SHA-256 in a scratch directory which is then removed, restored for real into a new
// directory, and refused when the target already holds files.

import (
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
	"github.com/aetherion/aetherion/providers/smb"
	"github.com/aetherion/aetherion/providers/webdav"
)

func TestFileBackups(t *testing.T) {
	sshAddr, s3ep, dav, smbAddr := os.Getenv("AETHER_TEST_SSH_ADDR"), os.Getenv("AETHER_TEST_S3"), os.Getenv("AETHER_TEST_WEBDAV"), os.Getenv("AETHER_TEST_SMB")
	if sshAddr == "" || s3ep == "" || dav == "" || smbAddr == "" {
		t.Skip("file store targets not configured (scripts/test-targets.sh)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ctx := context.Background()
	read := func(env string) string {
		b, err := os.ReadFile(os.Getenv(env))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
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
	sftpCfg := map[string]any{"host": host, "port": atoiT(t, port), "user": os.Getenv("AETHER_TEST_SSH_USER"), "host_key": read("AETHER_TEST_SSH_HOST_KEY"), "root": "/config"}
	s3Secret := `{"access_key":"` + os.Getenv("AETHER_TEST_S3_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_S3_SECRET") + `"}`
	davCfg := map[string]any{"url": dav, "user": "aeth", "allow_http": true}
	sh, sp, _ := strings.Cut(smbAddr, ":")
	smbCfg := map[string]any{"host": sh, "port": atoiT(t, sp), "share": "share", "user": "aeth"}

	s3Conn := connect("objects", "s3", s3Secret, map[string]any{"endpoint": s3ep})
	bucket := "aeth-bk-" + id
	c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": s3Conn, "operation": "s3.create_bucket", "params": map[string]any{"bucket": bucket}}, 201)
	if st := e.waitTerminal(tok, "acme", c["id"].(string))["status"]; st != "succeeded" {
		t.Fatalf("bucket: %v", st)
	}
	stores := []struct {
		name, conn, scope string
		fs                provider.FileStore
		pc                provider.Connection
	}{
		{"sftp", connect("sftp", "sftp", read("AETHER_TEST_SSH_KEY"), sftpCfg), "bk" + id, sftp.New(), provider.Connection{Config: sftpCfg, Secret: read("AETHER_TEST_SSH_KEY")}},
		{"s3", s3Conn, bucket + "/site", s3.New(), provider.Connection{Config: map[string]any{"endpoint": s3ep}, Secret: s3Secret}},
		{"webdav", connect("dav", "webdav", os.Getenv("AETHER_TEST_WEBDAV_PASSWORD"), davCfg), "bk" + id, webdav.New(), provider.Connection{Config: davCfg, Secret: os.Getenv("AETHER_TEST_WEBDAV_PASSWORD")}},
		{"smb", connect("nas", "smb", os.Getenv("AETHER_TEST_SMB_PASSWORD"), smbCfg), "bk" + id, smb.New(), provider.Connection{Config: smbCfg, Secret: os.Getenv("AETHER_TEST_SMB_PASSWORD")}},
	}
	blob := make([]byte, 300<<10+7)
	_, _ = rand.Read(blob)
	files := map[string][]byte{"page.html": []byte("<h1>hello</h1>"), "assets/app.js": []byte("console.log(1)"), "assets/img/logo.bin": blob, "empty.txt": {}}

	for _, st := range stores {
		t.Run(st.name, func(t *testing.T) {
			fs, err := st.fs.OpenFiles(ctx, st.pc)
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			for p, b := range files {
				w, err := fs.Create(ctx, st.scope+"/"+p, 0, int64(len(b)))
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
			// Database-style validation does not apply, but unsafe paths are refused.
			e.do("POST", o+"/backups", tok, map[string]any{"connection_id": st.conn, "schemas": []string{"../etc"}}, 400)
			e.do("POST", o+"/backups", tok, map[string]any{"connection_id": st.conn, "schemas": []string{st.scope, st.scope + "/assets"}}, 400)

			b := m(e.do("POST", o+"/backups", tok, map[string]any{"connection_id": st.conn, "schemas": []string{st.scope}, "retention_days": 1}, 202)["backup"])
			bid := b["id"].(string)
			e.drive(func() bool {
				b = m(e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"])
				if b["status"] == "failed" {
					t.Fatalf("backup failed: %v", b)
				}
				return b["status"] == "verified"
			})
			man := m(b["manifest"])
			if len(man["tables"].([]any)) != len(files) || man["consistency"] != "per_file" {
				t.Fatalf("manifest: %v", man)
			}
			// The restore test's scratch directory is gone again.
			lister := fs.(provider.FileLister)
			parent := ""
			if i := strings.LastIndex(st.scope, "/"); i > 0 {
				parent = st.scope[:i]
			}
			if parent != "" {
				left, err := lister.List(ctx, parent, 1000)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range left {
					if strings.Contains(f.Path, provider.ScratchPrefix) {
						t.Fatalf("scratch file left behind: %s", f.Path)
					}
				}
			}

			// A real restore into a new directory, then the same target is refused.
			dst := st.scope + "-restored"
			rr := m(e.do("POST", o+"/backups/"+bid+"/restore", tok, map[string]any{"schemas": map[string]string{st.scope: dst}, "reason": "restore drill"}, 202)["restore"])
			var run map[string]any
			e.drive(func() bool {
				run = m(e.do("GET", o+"/restores/"+rr["id"].(string), tok, nil, 200)["restore"])
				return run["status"] != "running"
			})
			if run["status"] != "succeeded" {
				t.Fatalf("restore: %v", run)
			}
			for p, want := range files {
				rc, err := fs.Open(ctx, dst+"/"+p, 0)
				if err != nil {
					t.Fatal(err)
				}
				got, _ := io.ReadAll(rc)
				rc.Close()
				if string(got) != string(want) {
					t.Fatalf("%s: restored %d bytes, want %d", p, len(got), len(want))
				}
			}
			rr = m(e.do("POST", o+"/backups/"+bid+"/restore", tok, map[string]any{"schemas": map[string]string{st.scope: dst}, "reason": "again"}, 202)["restore"])
			e.drive(func() bool {
				run = m(e.do("GET", o+"/restores/"+rr["id"].(string), tok, nil, 200)["restore"])
				return run["status"] != "running"
			})
			if run["status"] != "failed" || !strings.Contains(fmt.Sprint(run["error"]), "not empty") {
				t.Fatalf("restore over existing files: %v", run)
			}
		})
	}
	if cov := e.do("GET", o+"/backup-coverage", tok, nil, 200); !strings.Contains(fmt.Sprint(cov), "files") {
		t.Fatalf("coverage does not show file backups: %v", cov)
	}
}
