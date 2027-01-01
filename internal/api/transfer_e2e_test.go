package api_test

// Server-to-server transfers end to end (CAP-TRF-001..004, CAP-INT-062/063/064) against a real
// OpenSSH SFTP server, an S3 gateway, Apache WebDAV and Samba, started by
// scripts/test-targets.sh. A file travels SFTP -> S3 -> WebDAV -> SMB -> SFTP through the
// worker and keeps its SHA-256 at every hop.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/worker"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/sftp"
)

func TestLiveTransfers(t *testing.T) {
	sshAddr, s3ep, dav, smbAddr := os.Getenv("AETHER_TEST_SSH_ADDR"), os.Getenv("AETHER_TEST_S3"), os.Getenv("AETHER_TEST_WEBDAV"), os.Getenv("AETHER_TEST_SMB")
	if sshAddr == "" || s3ep == "" || dav == "" || smbAddr == "" {
		t.Skip("transfer targets not configured (scripts/test-targets.sh)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	read := func(env string) string {
		b, err := os.ReadFile(os.Getenv(env))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	connect := func(name, prov, secret string, cfg map[string]any) string {
		body := map[string]any{"name": name, "provider": prov, "discover": true, "config": cfg}
		if secret != "" {
			body["secret_ref"] = e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-secret", "value": secret}, 201)["ref"].(string)
		}
		id := e.do("POST", o+"/connections", tok, body, 201)["connection"].(map[string]any)["id"].(string)
		e.drive(func() bool {
			c := e.do("GET", o+"/connections/"+id, tok, nil, 200)["connection"].(map[string]any)
			if c["status"] == "error" {
				t.Fatalf("%s connection: %v", name, c)
			}
			return c["status"] == "connected"
		})
		return id
	}
	run := e.ts.URL // keep for messages
	_ = run
	host, port, _ := strings.Cut(sshAddr, ":")
	sftpCfg := map[string]any{"host": host, "port": atoiT(t, port), "user": os.Getenv("AETHER_TEST_SSH_USER"), "host_key": read("AETHER_TEST_SSH_HOST_KEY"), "root": "/config"}
	sftpConn := connect("sftp", "sftp", read("AETHER_TEST_SSH_KEY"), sftpCfg)
	s3Conn := connect("objects", "s3", `{"access_key":"`+os.Getenv("AETHER_TEST_S3_KEY")+`","secret_key":"`+os.Getenv("AETHER_TEST_S3_SECRET")+`"}`, map[string]any{"endpoint": s3ep})
	davConn := connect("dav", "webdav", os.Getenv("AETHER_TEST_WEBDAV_PASSWORD"), map[string]any{"url": dav, "user": "aeth", "allow_http": true})
	sh, sp, _ := strings.Cut(smbAddr, ":")
	smbConn := connect("nas", "smb", os.Getenv("AETHER_TEST_SMB_PASSWORD"), map[string]any{"host": sh, "port": atoiT(t, sp), "share": "share", "user": "aeth"})

	// Seed a 3 MB random file on the SFTP server.
	id := fmt.Sprint(time.Now().UnixNano() % 1e9)
	data := make([]byte, 3<<20+17)
	_, _ = rand.Read(data)
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	ctx := context.Background()
	pconn := provider.Connection{ID: "seed", Config: sftpCfg, Secret: read("AETHER_TEST_SSH_KEY")}
	fs, err := sftp.New().OpenFiles(ctx, pconn)
	if err != nil {
		t.Fatal(err)
	}
	w, err := fs.Create(ctx, "e2e/"+id+"/data.bin", 0, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(data)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// A bucket for the S3 hop, created through the change engine.
	bucket := "aeth-trf-" + id
	c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": s3Conn, "operation": "s3.create_bucket", "params": map[string]any{"bucket": bucket}}, 201)
	if st := e.waitTerminal(tok, "acme", c["id"].(string))["status"]; st != "succeeded" {
		t.Fatalf("bucket: %v", st)
	}

	// The organization requires encryption by default: unencrypted transports are refused up front.
	e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": sftpConn, "source_path": "e2e/" + id + "/data.bin",
		"target_connection_id": s3Conn, "target_path": bucket + "/data.bin", "allow_unencrypted": true}, 403)
	// And a transfer that does not ask for it fails in the worker, because the S3 gateway is http.
	tr := e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": sftpConn, "source_path": "e2e/" + id + "/data.bin",
		"target_connection_id": s3Conn, "target_path": bucket + "/data.bin"}, 201)
	got := waitTransfer(e, tok, tr["id"].(string))
	if got["status"] != "failed" || !strings.Contains(fmt.Sprint(got["error"]), "unencrypted") {
		t.Fatalf("unencrypted transport must be refused: %v", got)
	}
	e.do("PUT", o+"/transfer-settings", tok, map[string]any{"daily_bytes_limit": 1 << 30, "max_bandwidth_bps": 64 << 20, "require_encryption": false}, 200)

	hop := func(srcConn, srcPath, dstConn, dstPath string) map[string]any {
		t.Helper()
		tr := e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": srcConn, "source_path": srcPath, "target_connection_id": dstConn,
			"target_path": dstPath, "allow_unencrypted": true, "expected_sha256": want}, 201)
		if tr["bandwidth_bps"].(float64) != 64<<20 {
			t.Fatalf("the organization's bandwidth ceiling applies: %v", tr["bandwidth_bps"])
		}
		got := waitTransfer(e, tok, tr["id"].(string))
		if got["status"] != "succeeded" || got["sha256"] != want || got["bytes"].(float64) != float64(len(data)) || got["verified_by"] != "readback_sha256" || got["evidence_id"] == nil {
			t.Fatalf("%s -> %s: %v", srcPath, dstPath, got)
		}
		return got
	}
	hop(sftpConn, "e2e/"+id+"/data.bin", s3Conn, bucket+"/data.bin")
	hop(s3Conn, bucket+"/data.bin", davConn, "e2e/"+id+"/data.bin")
	hop(davConn, "e2e/"+id+"/data.bin", smbConn, "e2e/"+id+"/data.bin")
	hop(smbConn, "e2e/"+id+"/data.bin", sftpConn, "e2e/"+id+"/back.bin")
	// Exactly the body the console's Transfers page sends (web/src/pages/Transfers.tsx): empty
	// optional fields included, verify and bandwidth from its form.
	page := e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": s3Conn, "target_connection_id": sftpConn, "verify": "readback",
		"bandwidth_bps": 0, "allow_unencrypted": true, "source_path": bucket + "/data.bin", "target_path": "e2e/" + id + "/from-page.bin",
		"overwrite": false, "expected_sha256": "", "reason": ""}, 201)
	if got := waitTransfer(e, tok, page["id"].(string)); got["status"] != "succeeded" || got["sha256"] != want || got["verified_by"] != "readback_sha256" {
		t.Fatalf("transfer as the console sends it: %v", got)
	}
	// Overwrite is explicit.
	tr = e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": smbConn, "source_path": "e2e/" + id + "/data.bin", "target_connection_id": sftpConn,
		"target_path": "e2e/" + id + "/back.bin", "allow_unencrypted": true}, 201)
	if got := waitTransfer(e, tok, tr["id"].(string)); got["status"] != "failed" || !strings.Contains(fmt.Sprint(got["error"]), "overwrite") {
		t.Fatalf("existing target: %v", got)
	}
	// Paths cannot escape the store's root; non-file-store connections are refused.
	e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": sftpConn, "source_path": "../etc/passwd", "target_connection_id": smbConn, "target_path": "x"}, 400)
	// The quota counts what was moved in the last 24 hours.
	e.do("PUT", o+"/transfer-settings", tok, map[string]any{"daily_bytes_limit": 1 << 20, "require_encryption": false}, 200)
	e.do("POST", o+"/transfers", tok, map[string]any{"source_connection_id": sftpConn, "source_path": "e2e/" + id + "/data.bin", "target_connection_id": smbConn,
		"target_path": "e2e/" + id + "/again.bin", "allow_unencrypted": true}, 429)
	list := e.do("GET", o+"/transfers", tok, nil, 200)
	if list["bytes_last_24h"].(float64) < 4*float64(len(data)) {
		t.Fatalf("usage: %v", list["bytes_last_24h"])
	}

	// Resume on a real SFTP target: a partial file from an interrupted attempt is continued,
	// not restarted, and the result is still verified end to end.
	dst, _ := sftp.New().OpenFiles(ctx, pconn)
	defer dst.Close()
	st, _ := fs.Stat(ctx, "e2e/"+id+"/data.bin")
	part := fmt.Sprintf("e2e/%s/.resumed.bin.aetherion-part-%s-%d-%d", id, "resume01", st.Size, st.ModTime.Unix())
	pw, _ := dst.Create(ctx, part, 0, -1)
	_, _ = pw.Write(data[:1<<20])
	pw.Close()
	res, err := worker.Transfer(ctx, fs, dst, jobs.TransferInput{TransferID: "resume01", SourcePath: "e2e/" + id + "/data.bin", TargetPath: "e2e/" + id + "/resumed.bin", Verify: "readback"}, func(jobs.TransferProgress) {})
	if err != nil || res.ResumedFrom != 1<<20 || res.SHA256 != want {
		t.Fatalf("resume over SFTP: %v %+v", err, res)
	}
	r, _ := dst.Open(ctx, "e2e/"+id+"/resumed.bin", 0)
	b, _ := io.ReadAll(r)
	r.Close()
	if s := sha256.Sum256(b); hex.EncodeToString(s[:]) != want {
		t.Fatal("resumed file differs")
	}
	fs.Close()
}

func waitTransfer(e *env, tok, id string) map[string]any {
	var got map[string]any
	e.drive(func() bool {
		got = e.do("GET", "/api/v1/orgs/acme/transfers/"+id, tok, nil, 200)
		return got["status"] != "running"
	})
	return got
}
