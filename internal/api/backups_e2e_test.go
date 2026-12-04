package api_test

// Database backups end to end (CAP-BDR-001/005/006/008/009/010/011/012/016, CAP-DAT-006):
// a policy's scheduled backup is taken by the worker, encrypted by the control plane,
// verified by an isolated restore whose scratch schemas are dropped, reported against
// RPO/RTO, restored for real into a new schema, detected when tampered, and expired.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestDatabaseBackups(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "warehouse", "provider": "postgresql", "tier": "production", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	sim := e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
	target, err := pgx.Connect(context.Background(), fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close(context.Background())
	count := func(q string) int {
		var n int
		if err := target.QueryRow(context.Background(), q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}

	// ---- coverage and documented limitations (BDR-016) ----
	cov := e.do("GET", o+"/backup-coverage", tok, nil, 200)
	byName := func(c map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, x := range c["connections"].([]any) {
			xm := x.(map[string]any)
			out[xm["connection"].(string)] = xm
		}
		return out
	}
	cv := byName(cov)
	if cv["sim"]["status"] != "unsupported" || cv["warehouse"]["status"] != "unprotected" {
		t.Fatalf("coverage: %v", cov)
	}
	sup := cv["warehouse"]["backup_support"].(map[string]any)
	if sup["consistency"] != "application_consistent" || len(sup["limitations"].([]any)) < 3 || sup["docs"] != "docs/datastores/postgresql.md" {
		t.Fatalf("backup support: %v", sup)
	}

	// ---- policies (BDR-001) ----
	e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "sim-nightly", "connection_id": sim, "schemas": []string{"shop"}}, 400)
	e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "bad", "connection_id": conn, "schemas": []string{"pg_catalog"}}, 400)
	e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "short", "connection_id": conn, "schemas": []string{"shop"}, "interval_hours": 48, "retention_days": 1}, 400)
	pol := e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "shop-nightly", "connection_id": conn, "schemas": []string{"shop"},
		"interval_hours": 24, "retention_days": 7, "keep_last": 2, "rpo_minutes": 1440, "rto_minutes": 30}, 201)["policy"].(map[string]any)
	pid := pol["id"].(string)
	if pol["verify"] != true || pol["enabled"] != true {
		t.Fatalf("policy defaults: %v", pol)
	}
	rtok := e.do("POST", o+"/tokens", tok, map[string]any{"name": "ro", "scopes": []string{"read"}, "ttl_days": 7}, 201)["token"].(string)
	e.do("GET", o+"/backup-policies", rtok, nil, 200)
	e.do("POST", o+"/backup-policies/"+pid+"/run", rtok, nil, 403)

	// The scheduler starts the first backup immediately and only once.
	started, _, err := e.srv.Backups.Tick(e.ctx)
	if err != nil || started != 1 {
		t.Fatalf("tick: started=%d err=%v", started, err)
	}
	if again, _, _ := e.srv.Backups.Tick(e.ctx); again != 0 {
		t.Fatal("a policy must not be started twice in one interval")
	}
	list := e.do("GET", o+"/backups?policy_id="+pid, tok, nil, 200)["items"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["trigger"] != "schedule" {
		t.Fatalf("scheduled backup: %v", list)
	}
	bid := list[0].(map[string]any)["id"].(string)

	// ---- backup, then automatic restore test; verified only after it (BDR-006/010/011) ----
	var b map[string]any
	e.drive(func() bool {
		b = e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"].(map[string]any)
		return b["status"] == "verified" || b["status"] == "verification_failed" || b["status"] == "failed"
	})
	if b["status"] != "verified" {
		t.Fatalf("backup not verified: %v", b)
	}
	m := b["manifest"].(map[string]any)
	if m["consistency"] != "application_consistent" || b["consistency"] != "application_consistent" || m["format_version"].(float64) != 1 {
		t.Fatalf("consistency label (BDR-005): %v", m)
	}
	tables := map[string]map[string]any{}
	for _, x := range m["tables"].([]any) {
		tm := x.(map[string]any)
		tables[tm["name"].(string)] = tm
	}
	if tables["customers"]["rows"].(float64) != 100 || len(tables["customers"]["sha256"].(string)) != 64 || m["objects"].(map[string]any)["views"].(float64) != 1 {
		t.Fatalf("manifest checksums and objects (BDR-009): %v", m)
	}
	if b["evidence_id"] == nil || b["expires_at"] == nil || b["sha256"] == nil {
		t.Fatalf("backup record: %v", b)
	}
	rs := b["restores"].([]any)
	test := rs[0].(map[string]any)
	cmp := test["comparison"].(map[string]any)
	if test["purpose"] != "test" || test["status"] != "succeeded" || cmp["ok"] != true || cmp["matched"].(float64) != 2 || test["evidence_id"] == nil {
		t.Fatalf("restore test: %v", test)
	}
	if n := count(`SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'aeth_rt_%'`); n != 0 {
		t.Fatalf("restore test left %d scratch schemas behind", n)
	}

	// ---- the artifact is encrypted at rest (BDR-008) ----
	orgID := mustOrgID(e, tok, "acme")
	path := filepath.Join(e.srv.Cfg.BlobDir, "backups", orgID, bid+".aeb")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("AEB1")) || bytes.Contains(raw, []byte("c1@x")) || bytes.Contains(raw, []byte("CREATE TABLE")) {
		t.Fatal("artifact must be encrypted")
	}

	// ---- RPO/RTO report (BDR-012) ----
	rep := e.do("GET", o+"/backup-report", tok, nil, 200)
	pr := rep["policies"].([]any)[0].(map[string]any)
	if pr["status"] != "ok" || pr["rpo_met"] != true || pr["rto_met"] != true || pr["last_restore_test_ms"] == nil || pr["verified_30d"].(float64) != 1 {
		t.Fatalf("report: %v", pr)
	}
	if byName(e.do("GET", o+"/backup-coverage", tok, nil, 200))["warehouse"]["status"] != "protected" {
		t.Fatal("coverage after a verified backup")
	}

	// ---- real restore into a new schema (DAT-006) ----
	rpath := o + "/backups/" + bid + "/restore"
	e.do("POST", rpath, tok, map[string]any{"schemas": map[string]string{"shop": "shop_restored"}}, 400) // reason required
	e.do("POST", rpath, tok, map[string]any{"schemas": map[string]string{"nope": "x_restored"}, "reason": "drill"}, 400)
	e.do("POST", rpath, tok, map[string]any{"schemas": map[string]string{"shop": "aeth_rt_sneaky"}, "reason": "drill"}, 400)
	e.do("POST", rpath, rtok, map[string]any{"schemas": map[string]string{"shop": "shop_restored"}, "reason": "drill"}, 403)
	rr := e.do("POST", rpath, tok, map[string]any{"schemas": map[string]string{"shop": "shop_restored"}, "reason": "quarterly drill"}, 202)["restore"].(map[string]any)
	var run map[string]any
	e.drive(func() bool {
		run = e.do("GET", o+"/restores/"+rr["id"].(string), tok, nil, 200)["restore"].(map[string]any)
		return run["status"] != "running"
	})
	if run["status"] != "succeeded" || run["comparison"].(map[string]any)["ok"] != true {
		t.Fatalf("restore: %v", run)
	}
	if count(`SELECT count(*) FROM shop_restored.customers`) != 100 || count(`SELECT count(*) FROM shop_restored.order_totals`) != 0 {
		t.Fatal("restored data")
	}
	// Restoring over an existing schema is refused by the worker; the original is untouched.
	rr2 := e.do("POST", rpath, tok, map[string]any{"schemas": map[string]string{"shop": "shop"}, "reason": "overwrite attempt"}, 202)["restore"].(map[string]any)
	e.drive(func() bool {
		run = e.do("GET", o+"/restores/"+rr2["id"].(string), tok, nil, 200)["restore"].(map[string]any)
		return run["status"] != "running"
	})
	if run["status"] != "failed" || count(`SELECT count(*) FROM shop.customers`) != 100 {
		t.Fatalf("restore over existing schema: %v", run)
	}

	// ---- a manual backup without verification is completed, never verified ----
	mb := e.do("POST", o+"/backups", tok, map[string]any{"connection_id": conn, "schemas": []string{"shop"}, "verify": false, "retention_days": 1}, 202)["backup"].(map[string]any)
	mid := mb["id"].(string)
	e.drive(func() bool {
		return e.do("GET", o+"/backups/"+mid, tok, nil, 200)["backup"].(map[string]any)["status"] == "completed"
	})
	e.do("POST", o+"/backups/"+mid+"/restore", tok, map[string]any{"schemas": map[string]string{"shop": "shop_unverified"}, "reason": "x"}, 409)

	// ---- tampering is detected and fails verification (BDR-008/011) ----
	mpath := filepath.Join(e.srv.Cfg.BlobDir, "backups", orgID, mid+".aeb")
	data, _ := os.ReadFile(mpath)
	data[len(data)/2] ^= 0xff
	if err := os.WriteFile(mpath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e.do("POST", o+"/backups/"+mid+"/verify", tok, nil, 202)
	var tb map[string]any
	e.drive(func() bool {
		tb = e.do("GET", o+"/backups/"+mid, tok, nil, 200)["backup"].(map[string]any)
		return tb["status"] != "completed"
	})
	if tb["status"] != "verification_failed" {
		t.Fatalf("tampered artifact: %v", tb)
	}
	if count(`SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'aeth_rt_%'`) != 0 {
		t.Fatal("failed restore test left scratch schemas")
	}
	e.drive(func() bool {
		for _, n := range e.do("GET", o+"/notifications", tok, nil, 200)["items"].([]any) {
			if n.(map[string]any)["kind"] == "backup_verification_failed" {
				return true
			}
		}
		return false
	})

	// ---- retention expires old backups and deletes artifacts, keeping keep_last (BDR-008) ----
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(e.ctx, `UPDATE backups SET expires_at = now() - interval '1 minute'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, expired, err := e.srv.Backups.Tick(e.ctx)
	if err != nil || expired != 1 {
		t.Fatalf("expired=%d err=%v (only the manual backup may expire; the policy keeps its newest 2)", expired, err)
	}
	if e.do("GET", o+"/backups/"+mid, tok, nil, 200)["backup"].(map[string]any)["status"] != "expired" {
		t.Fatal("manual backup should be expired")
	}
	if _, err := os.Stat(mpath); !os.IsNotExist(err) {
		t.Fatal("expired artifact must be deleted")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("kept backup's artifact must remain")
	}
	e.do("POST", o+"/backups/"+mid+"/verify", tok, nil, 409)

	// ---- policy updates and audit ----
	up := e.do("PATCH", o+"/backup-policies/"+pid, tok, map[string]any{"enabled": false}, 200)["policy"].(map[string]any)
	if up["enabled"] != false {
		t.Fatal("disable policy")
	}
	e.do("PATCH", o+"/backup-policies/"+pid, tok, map[string]any{"connection_id": sim}, 400)
	if lastAuditSeqAction(e, tok, "backup.verified") == 0 || lastAuditSeqAction(e, tok, "backup.restored") == 0 || lastAuditSeqAction(e, tok, "backup.expired") == 0 {
		t.Fatal("audit trail")
	}
}
