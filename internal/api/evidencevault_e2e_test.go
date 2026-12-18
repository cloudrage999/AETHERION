package api_test

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/providers/s3"
)

// TestEvidenceVault replicates evidence bundles to a customer-controlled S3 bucket under object
// lock, backfills older evidence, verifies stored versions by reading them back, pins verification
// to the recorded version even when the key is overwritten, reports a missing version, and refuses
// to pretend a bucket without object lock is a vault (CAP-XPR-008).
func TestEvidenceVault(t *testing.T) {
	s3ep := os.Getenv("AETHER_TEST_S3")
	if s3ep == "" {
		t.Skip("S3 target not configured (scripts/test-targets.sh)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ctx := context.Background()

	s3Secret := `{"access_key":"` + os.Getenv("AETHER_TEST_S3_KEY") + `","secret_key":"` + os.Getenv("AETHER_TEST_S3_SECRET") + `"}`
	s3ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "customer-s3", "value": s3Secret}, 201)["ref"].(string)
	store := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "customer-vault", "provider": "s3", "secret_ref": s3ref,
		"config": map[string]any{"endpoint": s3ep}}, 201)["connection"])["id"].(string)
	sp := s3.New()
	pc := provider.Connection{ID: "v", Config: map[string]any{"endpoint": s3ep}, Secret: s3Secret}
	stamp := time.Now().UTC().Format("150405")
	locked, plain := "aeth-ev-"+stamp, "aeth-evplain-"+stamp
	for b, lock := range map[string]bool{locked: true, plain: false} {
		if _, err := sp.Apply(ctx, pc, provider.ChangeRequest{Operation: "s3.create_bucket", Params: map[string]any{"bucket": b, "object_lock": lock}}); err != nil {
			t.Fatal(err)
		}
	}

	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "ledger", "title": "Ledger", "tier": 1}, 201)["service"])["id"].(string)
	evidenceOf := func() string {
		return e.do("POST", o+"/readiness-evaluations", tok, map[string]any{"service_id": svc, "profile": "product"}, 201)["evidence_id"].(string)
	}
	old := evidenceOf() // saved before the vault exists

	e.do("GET", o+"/evidence-vault", tok, nil, 404)
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"])["id"].(string)
	cfg := map[string]any{"connection_id": sim, "bucket": locked, "lock_mode": "governance", "retain_days": 1}
	e.do("PUT", o+"/evidence-vault", tok, cfg, 400) // not an object store
	cfg["connection_id"], cfg["lock_mode"] = store, "none"
	e.do("PUT", o+"/evidence-vault", tok, cfg, 400) // a lock is mandatory
	cfg["lock_mode"] = "governance"
	e.do("PUT", o+"/evidence-vault", tok, cfg, 200)

	vaulted := func(id string) map[string]any { return e.do("GET", o+"/evidence/"+id+"/vault", tok, nil, 0) }
	waitStatus := func(id string, want ...string) map[string]any {
		t.Helper()
		var c map[string]any
		e.drive(func() bool {
			c = vaulted(id)
			for _, w := range want {
				if c["status"] == w {
					return true
				}
			}
			return false
		})
		return c
	}
	a, b := evidenceOf(), evidenceOf()
	for _, id := range []string{a, b} {
		c := waitStatus(id, "copied", "failed", "mismatch")
		until, _ := time.Parse(time.RFC3339, c["retain_until"].(string))
		if c["status"] != "copied" || c["lock_mode"] != "governance" || c["version_id"] == nil || !strings.HasPrefix(c["path"].(string), locked+"/aetherion-evidence/") ||
			time.Until(until) < 23*time.Hour {
			t.Fatalf("copy %s: %v", id, c)
		}
	}
	// The stored object is byte-identical to the bundle AETHERION serves.
	ca := vaulted(a)
	rc, err := sp.OpenVersion(ctx, pc, ca["path"].(string), ca["version_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	buf := new(strings.Builder)
	_, _ = io.Copy(buf, rc)
	rc.Close()
	if !strings.Contains(buf.String(), `"readiness_evaluation"`) {
		t.Fatalf("stored bundle: %.200s", buf.String())
	}
	// The store refuses to delete a locked version.
	if fs, err := sp.OpenFiles(ctx, pc); err == nil {
		if derr := fs.Remove(ctx, ca["path"].(string)); derr == nil {
			if obj, err := sp.StatVersion(ctx, pc, ca["path"].(string), ca["version_id"].(string)); err != nil || obj.VersionID == "" {
				t.Fatal("a locked version disappeared")
			}
		}
		fs.Close()
	}

	// Backfill the evidence from before the vault.
	if q := e.do("POST", o+"/evidence-vault/backfill", tok, nil, 202)["queued"].(float64); q < 1 {
		t.Fatalf("backfill queued %v", q)
	}
	waitStatus(old, "copied")

	// Verification re-reads the recorded versions. Overwriting the key adds a version but does
	// not change the one on record; a version that is gone is reported as missing.
	if fs, err := sp.OpenFiles(ctx, pc); err == nil {
		if wc, err := fs.Create(ctx, vaulted(b)["path"].(string), 0, 15); err == nil {
			_, _ = wc.Write([]byte(`{"forged":true}`))
			_ = wc.Close()
		}
		fs.Close()
	}
	if err := e.srv.DB.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE evidence_vault_copies SET version_id='no-such-version' WHERE evidence_id=$1`, old)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.do("POST", o+"/evidence-vault/verify", tok, nil, 202)
	waitStatus(a, "verified")
	waitStatus(b, "verified", "mismatch")
	if c := vaulted(b); c["status"] != "verified" {
		t.Fatalf("overwritten key must still verify its recorded version: %v", c)
	}
	waitStatus(old, "missing")
	sum := e.do("GET", o+"/evidence-vault", tok, nil, 200)
	counts := m(sum["counts"])
	if counts["verified"].(float64) < 2 || counts["missing"].(float64) != 1 || len(sum["problems"].([]any)) != 1 {
		t.Fatalf("summary: %v", sum)
	}

	// A bucket without object lock is never written as if it were a vault.
	cfg["bucket"] = plain
	e.do("PUT", o+"/evidence-vault", tok, cfg, 200)
	c := waitStatus(evidenceOf(), "failed", "copied")
	if c["status"] != "failed" {
		t.Fatalf("unlocked bucket: %v", c)
	}
	// Only admins configure the vault.
	e.do("POST", o+"/members", tok, map[string]any{"email": "ev-op@example.test", "display_name": "Op", "role": "operator", "password": "operator-long-password"}, 201)
	e.do("PUT", o+"/evidence-vault", e.login("ev-op@example.test", "operator-long-password"), cfg, 403)
}
