package api_test

// Customer-managed keys end to end (CAP-SEC-016), against a real Vault Transit engine:
// enabling BYOK re-encrypts the org's existing secrets under a data key that only the
// customer key can unwrap, and new secrets follow; the database never holds the data key or
// the key service token in the clear; jobs keep getting credentials; when the customer
// disables decryption on their key, the secrets become unreadable (fail closed) and the
// credential is refused; after re-enabling, rotation rewraps under the new key version; and
// disabling BYOK moves the secrets back to the platform key.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestCustomerManagedKeys(t *testing.T) {
	addr := os.Getenv("AETHER_TEST_TRANSIT")
	if addr == "" {
		t.Skip("Transit key service not configured (scripts/test-targets.sh kms)")
	}
	root := os.Getenv("AETHER_TEST_TRANSIT_TOKEN")
	vault := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, addr+"/v1/"+path, strings.NewReader(body))
		req.Header.Set("X-Vault-Token", root)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	key := "aeth-kek-" + randSuffix()
	if c, b := vault("POST", "transit/keys/"+key, `{}`); c >= 300 {
		t.Fatalf("create key: %d %s", c, b)
	}

	e := setup(t)
	prepareTarget(t)
	e.srv.Secrets.KMSAllowHTTP = true
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "other", "value": "s3cr3t-before"}, 201)

	// Only org administrators manage keys; settings are validated; the service must answer.
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "dev-long-password"}, 201)
	dev := e.login("dev@example.test", "dev-long-password")
	cfg := map[string]any{"addr": addr, "mount": "transit", "key": key, "token": root}
	e.do("PUT", o+"/kms", dev, cfg, 403)
	e.do("PUT", o+"/kms", tok, map[string]any{"addr": addr, "key": "../sys", "token": root}, 400)
	e.do("PUT", o+"/kms", tok, map[string]any{"addr": "http://169.254.169.254", "key": key, "token": root}, 424)
	e.do("PUT", o+"/kms", tok, map[string]any{"addr": addr, "key": key, "token": "wrong-token"}, 424)
	e.do("POST", o+"/kms/rotate", tok, nil, 409)
	if st := e.do("GET", o+"/kms", tok, nil, 200)["kms"].(map[string]any); st["enabled"] != false || st["secrets_platform_key"].(float64) != 2 {
		t.Fatalf("initial status: %v", st)
	}

	// ---- enable ----
	en := e.do("PUT", o+"/kms", tok, cfg, 200)
	if en["secrets_reencrypted"].(float64) != 2 {
		t.Fatalf("enable: %v", en)
	}
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "after", "value": "s3cr3t-after"}, 201)
	st := e.do("GET", o+"/kms", tok, nil, 200)["kms"].(map[string]any)
	if st["enabled"] != true || st["secrets_customer_key"].(float64) != 3 || st["secrets_platform_key"].(float64) != 0 || st["kek_version"].(float64) != 1 {
		t.Fatalf("status: %v", st)
	}
	if b := marshal(st); strings.Contains(b, root) {
		t.Fatal("key service token returned by the API")
	}
	// What the database holds: no token, no data key, and secrets the master key cannot open.
	var dump string
	_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT (SELECT string_agg(row_to_json(k)::text, '') FROM tenant_kms k) || (SELECT string_agg(row_to_json(d)::text, '') FROM tenant_data_keys d)`).Scan(&dump)
	})
	if strings.Contains(dump, root) || !strings.Contains(dump, "vault:v1:") {
		t.Fatalf("stored key material: %s", dump)
	}
	var auditDump string
	_ = e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT coalesce(string_agg(payload::text, ''), '') FROM audit_log WHERE action LIKE 'kms.%'`).Scan(&auditDump)
	})
	if strings.Contains(auditDump, root) || !strings.Contains(auditDump, "secrets_reencrypted") {
		t.Fatalf("audit: %s", auditDump)
	}

	// Jobs still get their credential: discovery connects.
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "target", "provider": "postgresql", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	connStatus := func() string {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"].(string)
	}
	e.drive(func() bool { return connStatus() == "connected" })
	if v, err := e.srv.Secrets.Resolve(e.ctx, orgID(t, e), "local:after"); err != nil || v != "s3cr3t-after" {
		t.Fatalf("resolve: %q %v", v, err)
	}

	// ---- the customer cuts access: fail closed ----
	// (Two rotations, then old versions are no longer allowed to decrypt.)
	vault("POST", "transit/keys/"+key+"/rotate", `{}`)
	vault("POST", "transit/keys/"+key+"/rotate", `{}`)
	if c, b := vault("POST", "transit/keys/"+key+"/config", `{"min_decryption_version":3}`); c >= 300 {
		t.Fatalf("restrict key: %d %s", c, b)
	}
	e.srv.Secrets.FlushKeys()
	if _, err := e.srv.Secrets.Resolve(e.ctx, orgID(t, e), "local:other"); err == nil || !strings.Contains(err.Error(), "customer-managed key unavailable") {
		t.Fatalf("secret readable without the customer key: %v", err)
	}
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	e.drive(func() bool { return connStatus() == "error" })
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "blocked", "value": "x"}, 0)
	if st := e.do("GET", o+"/kms", tok, nil, 200)["kms"].(map[string]any); st["last_error"] == nil {
		t.Fatalf("key service failure not reported: %v", st)
	}
	e.do("DELETE", o+"/kms", tok, nil, 424) // moving back needs the key too

	// ---- access restored; the customer rotates; we rewrap ----
	if c, b := vault("POST", "transit/keys/"+key+"/config", `{"min_decryption_version":1}`); c >= 300 {
		t.Fatalf("restore key: %d %s", c, b)
	}
	if st := e.do("POST", o+"/kms/rotate", tok, nil, 200)["kms"].(map[string]any); st["kek_version"].(float64) != 3 {
		t.Fatalf("rewrap: %v", st)
	}
	// Old key versions can now be retired at the service and secrets stay readable.
	if c, b := vault("POST", "transit/keys/"+key+"/config", `{"min_decryption_version":3}`); c >= 300 {
		t.Fatalf("retire v1-v2: %d %s", c, b)
	}
	e.srv.Secrets.FlushKeys()
	if v, err := e.srv.Secrets.Resolve(e.ctx, orgID(t, e), "local:other"); err != nil || v != "s3cr3t-before" {
		t.Fatalf("after rotation: %q %v", v, err)
	}
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	e.drive(func() bool { return connStatus() == "connected" })

	// ---- disable: back to the platform key, readable without the customer key ----
	if d := e.do("DELETE", o+"/kms", tok, nil, 200); d["secrets_reencrypted"].(float64) < 3 || d["kms"].(map[string]any)["enabled"] != false {
		t.Fatalf("disable: %v", d)
	}
	vault("POST", "transit/keys/"+key+"/rotate", `{}`)
	vault("POST", "transit/keys/"+key+"/config", `{"min_decryption_version":4}`)
	e.srv.Secrets.FlushKeys()
	if v, err := e.srv.Secrets.Resolve(e.ctx, orgID(t, e), "local:after"); err != nil || v != "s3cr3t-after" {
		t.Fatalf("after disable: %q %v", v, err)
	}
	if !bytes.Contains([]byte(marshal(e.do("GET", o+"/kms", tok, nil, 200))), []byte(`"secrets_customer_key":0`)) {
		t.Fatal("secrets left under the customer key")
	}
}

func orgID(t *testing.T, e *env) string {
	var id string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT id::text FROM organizations WHERE slug='acme'`).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func marshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func randSuffix() string { return strconv.FormatInt(time.Now().UnixNano(), 36) }
