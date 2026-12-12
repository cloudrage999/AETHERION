package api_test

// Certificate lifecycle end to end (CAP-INF-013): a Vault PKI connection is discovered, a
// certificate is issued into a KV path and then rotated through the change engine (plan,
// approval, apply, verification against Vault), and the certificate report shows what expires
// soon. The private key never reaches AETHERION's API, audit log or change records.

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestCertificateLifecycle(t *testing.T) {
	vault := os.Getenv("AETHER_TEST_TRANSIT")
	if vault == "" {
		t.Skip("AETHER_TEST_TRANSIT not set (scripts/test-targets.sh kms)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-cert@example.test", "display_name": "Second admin", "role": "admin", "password": "long-enough-password"}, 201)
	appr := e.login("appr-cert@example.test", "long-enough-password")

	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "vault-pki", "value": os.Getenv("AETHER_TEST_TRANSIT_TOKEN")}, 201)["ref"].(string)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "pki", "provider": "vaultpki", "discover": true, "secret_ref": ref,
		"config": map[string]any{"url": vault, "allow_http": true}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"])["status"] == "connected"
	})

	change := func(op string, params map[string]any) map[string]any {
		t.Helper()
		c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": conn, "operation": op, "params": params}, 201)
		got := e.waitTerminal(tok, org, c["id"].(string))
		if got["status"] == "awaiting_approval" {
			e.do("POST", o+"/changes/"+c["id"].(string)+"/approve", appr, map[string]any{"comment": "ok"}, 200)
			got = e.waitTerminal(tok, org, c["id"].(string))
		}
		if got["status"] != "succeeded" {
			t.Fatalf("%s: %v", op, got)
		}
		return got
	}
	path := fmt.Sprintf("services/shop-%d/tls", time.Now().UnixNano()%1e9)
	params := map[string]any{"role": "services", "common_name": "shop.example.test", "ttl": "72h", "store_path": path}
	change("vaultpki.issue_certificate", params)
	params["revoke_previous"] = true
	change("vaultpki.issue_certificate", params)

	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	var rep map[string]any
	e.drive(func() bool {
		rep = e.do("GET", o+"/certificates?within_days=30&attention=true", tok, nil, 200)
		for _, it := range rep["items"].([]any) {
			if m(it)["common_name"] == "shop.example.test" && m(it)["state"] == "expiring" {
				return true
			}
		}
		return false
	})
	all := e.do("GET", o+"/certificates?within_days=1", tok, nil, 200)
	counts := m(all["counts"])
	if counts["revoked"].(float64) < 1 || counts["ok"].(float64) < 1 {
		t.Fatalf("certificate counts (one rotated away and revoked, one valid for 3 days): %v", counts)
	}
	for _, it := range rep["items"].([]any) {
		if s := m(it)["state"]; s == "ok" || s == "revoked" {
			t.Fatalf("attention view lists a %s certificate", s)
		}
	}

	// The private key is never stored by AETHERION.
	var leaks int
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT (SELECT count(*) FROM change_requests c WHERE strpos(row_to_json(c)::text, 'PRIVATE KEY') > 0)
			+ (SELECT count(*) FROM audit_log a WHERE strpos(row_to_json(a)::text, 'PRIVATE KEY') > 0)
			+ (SELECT count(*) FROM jobs j WHERE strpos(row_to_json(j)::text, 'PRIVATE KEY') > 0)
			+ (SELECT count(*) FROM entities x WHERE strpos(row_to_json(x)::text, 'PRIVATE KEY') > 0)`).Scan(&leaks)
	}); err != nil || leaks != 0 {
		t.Fatalf("private key material stored: %d %v", leaks, err)
	}
	if strings.Contains(fmt.Sprint(all), "PRIVATE") {
		t.Fatal("private key in the API")
	}
}
