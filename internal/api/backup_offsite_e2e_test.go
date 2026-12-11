package api_test

// Offsite and immutable backup copies end to end (CAP-BDR-003/004): a policy's backup is
// copied, still encrypted, to an object-locked S3 bucket; the store reports the lock; a copy
// to a bucket without object lock fails instead of being written unlocked; and after the
// local artifact is lost, the copy is recovered, accepted only after it decrypts to the
// recorded checksum, and restore-tested again.

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/s3"
)

func TestOffsiteBackups(t *testing.T) {
	s3ep := os.Getenv("AETHER_TEST_S3")
	if s3ep == "" {
		t.Skip("S3 target not configured (scripts/test-targets.sh)")
	}
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	s3Secret := `{"access_key":"` + os.Getenv("AETHER_TEST_S3_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_S3_SECRET") + `"}`
	s3ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "s3", "value": s3Secret}, 201)["ref"].(string)
	vault := e.do("POST", o+"/connections", tok, map[string]any{"name": "vault", "provider": "s3", "secret_ref": s3ref,
		"config": map[string]any{"endpoint": s3ep}}, 201)["connection"].(map[string]any)["id"].(string)

	// Buckets: one with object lock, one without.
	sp := s3.New()
	pc := provider.Connection{ID: "vault", Config: map[string]any{"endpoint": s3ep}, Secret: s3Secret}
	stamp := time.Now().UTC().Format("150405")
	locked, plain := "aeth-vault-"+stamp, "aeth-novault-"+stamp
	for b, lock := range map[string]bool{locked: true, plain: false} {
		if _, err := sp.Apply(context.Background(), pc, provider.ChangeRequest{Operation: "s3.create_bucket", Params: map[string]any{"bucket": b, "object_lock": lock}}); err != nil {
			t.Fatal(err)
		}
	}

	// ---- validation ----
	pol := func(name string, off map[string]any, code int) map[string]any {
		return e.do("POST", o+"/backup-policies", tok, map[string]any{"name": name, "connection_id": conn, "schemas": []string{"shop"}, "offsite": off}, code)
	}
	pol("no-days", map[string]any{"connection_id": vault, "bucket": locked, "lock_mode": "governance"}, 400)
	pol("bad-mode", map[string]any{"connection_id": vault, "bucket": locked, "lock_mode": "forever", "lock_days": 1}, 400)
	pol("not-object-store", map[string]any{"connection_id": conn, "bucket": locked}, 400)
	pol("bad-bucket", map[string]any{"connection_id": vault, "bucket": "Bad_Bucket"}, 400)
	p := pol("shop-offsite", map[string]any{"connection_id": vault, "bucket": locked, "prefix": "acme/db", "lock_mode": "governance", "lock_days": 1}, 201)["policy"].(map[string]any)
	if off := p["offsite"].(map[string]any); off["bucket"] != locked || off["lock_mode"] != "governance" || off["lock_days"].(float64) != 1 {
		t.Fatalf("policy offsite: %v", p)
	}

	// ---- the policy's backup is verified and copied under lock ----
	if started, _, err := e.srv.Backups.Tick(e.ctx); err != nil || started != 1 {
		t.Fatalf("tick: %d %v", started, err)
	}
	bid := e.do("GET", o+"/backups?policy_id="+p["id"].(string), tok, nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	var b map[string]any
	var cp map[string]any
	e.drive(func() bool {
		b = e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"].(map[string]any)
		cs, _ := b["copies"].([]any)
		if len(cs) == 0 {
			return false
		}
		cp = cs[0].(map[string]any)
		return b["status"] != "running" && b["status"] != "completed" && cp["status"] != "running"
	})
	if b["status"] != "verified" || cp["status"] != "copied" {
		t.Fatalf("backup %v, copy %v", b["status"], cp)
	}
	until, _ := time.Parse(time.RFC3339, cp["retain_until"].(string))
	if cp["lock_mode"] != "governance" || cp["version_id"] == nil || cp["evidence_id"] == nil || cp["path"] != locked+"/acme/db/"+bid+".aeb" ||
		time.Until(until) < 23*time.Hour || time.Until(until) > 25*time.Hour {
		t.Fatalf("copy: %v", cp)
	}
	rep := cp["reported"].(map[string]any)
	if rep["mode"] != "governance" || rep["version_id"] != cp["version_id"] {
		t.Fatalf("store-reported lock: %v", rep)
	}

	pr := e.do("GET", o+"/backup-report", tok, nil, 200)["policies"].([]any)[0].(map[string]any)
	if pr["offsite_configured"] != true || pr["last_offsite_copy_at"] == nil {
		t.Fatalf("report: %v", pr)
	}

	// The offsite object is the encrypted artifact, and the store reports its lock.
	ver := cp["version_id"].(string)
	obj, err := sp.StatVersion(context.Background(), pc, cp["path"].(string), ver)
	if err != nil || obj.Mode != provider.LockGovernance {
		t.Fatalf("stat: %+v %v", obj, err)
	}
	rc, err := sp.OpenVersion(context.Background(), pc, cp["path"].(string), ver)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.HasPrefix(raw, []byte("AEB1")) || bytes.Contains(raw, []byte("CREATE TABLE")) {
		t.Fatal("the offsite copy must be the encrypted artifact")
	}

	// ---- a bucket without object lock is refused, never written unlocked ----
	rtok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("POST", o+"/backups/"+bid+"/copies", rtok, map[string]any{"connection_id": vault, "bucket": plain}, 403)
	bad := e.do("POST", o+"/backups/"+bid+"/copies", tok, map[string]any{"connection_id": vault, "bucket": plain, "lock_mode": "compliance", "lock_days": 1}, 202)["copy"].(map[string]any)
	var bc map[string]any
	e.drive(func() bool {
		for _, c := range e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"].(map[string]any)["copies"].([]any) {
			if c.(map[string]any)["id"] == bad["id"] {
				bc = c.(map[string]any)
			}
		}
		return bc != nil && bc["status"] != "running"
	})
	if bc["status"] != "failed" || bc["version_id"] != nil {
		t.Fatalf("copy to an unlocked bucket: %v", bc)
	}
	// An unlocked copy is allowed when asked for explicitly.
	e.do("POST", o+"/backups/"+bid+"/copies", tok, map[string]any{"connection_id": vault, "bucket": plain}, 202)

	// A newer object written at the same key does not affect recovery, which reads by version.
	junk := []byte("not a backup")
	if _, err := sp.PutImmutable(context.Background(), pc, cp["path"].(string), bytes.NewReader(junk), int64(len(junk)),
		"0b9a1a7ab3f2e2e5f4c9b5f61b7bd5dc7d2c7a0cfd3de0b1f8f0f4d0c3c5b2a1", "00000000000000000000000000000000", provider.ObjectLock{Mode: provider.LockNone}); err == nil {
		t.Fatal("a PUT with wrong digests must be rejected")
	}

	// ---- recovery after the local artifact is lost ----
	orgID := mustOrgID(e, tok, "acme")
	local := filepath.Join(e.srv.Cfg.BlobDir, "backups", orgID, bid+".aeb")
	if err := os.Remove(local); err != nil {
		t.Fatal(err)
	}
	e.do("POST", o+"/backups/"+bid+"/copies/"+bad["id"].(string)+"/recover", tok, nil, 409) // a failed copy cannot be recovered
	e.do("POST", o+"/backups/"+bid+"/copies/not-a-uuid/recover", tok, nil, 404)
	e.do("POST", o+"/backups/"+bid+"/copies/"+cp["id"].(string)+"/recover", rtok, nil, 403)
	restoresBefore := len(b["restores"].([]any))
	rec := e.do("POST", o+"/backups/"+bid+"/copies/"+cp["id"].(string)+"/recover", tok, nil, 202)["copy"].(map[string]any)
	if rec["kind"] != "recover" || rec["source_copy_id"] != cp["id"] {
		t.Fatalf("recover: %v", rec)
	}
	var rc2 map[string]any
	e.drive(func() bool {
		b = e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"].(map[string]any)
		for _, c := range b["copies"].([]any) {
			if c.(map[string]any)["id"] == rec["id"] {
				rc2 = c.(map[string]any)
			}
		}
		rs := b["restores"].([]any)
		return rc2["status"] != "running" && len(rs) > restoresBefore && rs[0].(map[string]any)["status"] != "running"
	})
	if rc2["status"] != "recovered" || rc2["evidence_id"] == nil {
		t.Fatalf("recovery: %v", rc2)
	}
	if _, err := os.Stat(local); err != nil {
		t.Fatal("recovered artifact must be back on disk")
	}
	if rt := b["restores"].([]any)[0].(map[string]any); rt["purpose"] != "test" || rt["status"] != "succeeded" || b["status"] != "verified" {
		t.Fatalf("restore test after recovery: %v / %v", rt, b["status"])
	}
	if lastAuditSeqAction(e, tok, "backup.copied") == 0 || lastAuditSeqAction(e, tok, "backup.recovered") == 0 || lastAuditSeqAction(e, tok, "backup.copy_failed") == 0 {
		t.Fatal("audit trail")
	}
}
