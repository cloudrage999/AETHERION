package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/secrets"
)

// TestSecretMigration moves a PostgreSQL connection's credential to Vault by re-issuing it: a
// new password is staged in Vault, set on the login role by a worker that authenticates with the
// current one, proven with a fresh login, and the old password is refused afterwards. The old
// value never leaves AETHERION; a provider that cannot re-issue is left for manual re-issue
// (CAP-MIG-030).
func TestSecretMigration(t *testing.T) {
	vaultAddr, vaultToken := os.Getenv("AETHER_TEST_TRANSIT"), os.Getenv("AETHER_TEST_TRANSIT_TOKEN")
	if vaultAddr == "" {
		t.Skip("AETHER_TEST_TRANSIT (Vault dev server) not set")
	}
	e := setup(t)
	prepareTarget(t)
	e.srv.Secrets.Vault = &secrets.OpenBao{Addr: vaultAddr, Token: vaultToken}
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ctx := context.Background()

	host, user, pass, dbname := targetDSN()
	admin, err := pgx.Connect(ctx, fmt.Sprintf("postgres://%s:%s@%s:5432/%s?sslmode=disable", user, pass, host, dbname))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	const oldPass = "app-rot-original-password-123"
	_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS app_rot`)
	if _, err := admin.Exec(ctx, `CREATE ROLE app_rot LOGIN PASSWORD '`+oldPass+`'; GRANT CONNECT ON DATABASE `+dbname+` TO app_rot; GRANT USAGE ON SCHEMA shop TO app_rot`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), `DROP OWNED BY app_rot; DROP ROLE IF EXISTS app_rot`) })
	login := func(pw string) error {
		c, err := pgx.Connect(ctx, fmt.Sprintf("postgres://app_rot:%s@%s:5432/%s?sslmode=disable", pw, host, dbname))
		if err == nil {
			c.Close(ctx)
		}
		return err
	}
	if err := login(oldPass); err != nil {
		t.Fatalf("role setup: %v", err)
	}

	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "app-rot", "value": oldPass}, 201)["ref"].(string)
	pg := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "orders-app", "provider": "postgresql", "secret_ref": ref,
		"config": map[string]any{"host": host, "user": "app_rot", "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"])["id"].(string)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "sim-key", "value": "simulated-key-value-0001"}, 201)
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "secret_ref": "local:sim-key"}, 201)["connection"])["id"].(string)

	e.do("POST", o+"/secret-migrations", tok, map[string]any{"name": "x", "connection_ids": []string{pg}, "target": "vault", "target_path": "../x"}, 400)
	e.do("POST", o+"/secret-migrations", tok, map[string]any{"name": "x", "connection_ids": []string{pg, pg}, "target": "vault", "target_path": "secret/aeth"}, 400)
	e.do("POST", o+"/secret-migrations", tok, map[string]any{"name": "x", "connection_ids": []string{pg}, "target": "s3", "target_path": "secret/aeth"}, 400)
	mig := e.do("POST", o+"/secret-migrations", tok, map[string]any{"name": "to vault", "connection_ids": []string{pg, sim}, "target": "vault", "target_path": "secret/aetherion-e2e"}, 201)
	id := mig["id"].(string)
	items := map[string]map[string]any{}
	for _, it := range mig["items"].([]any) {
		items[m(it)["connection"].(string)] = m(it)
	}
	if mig["status"] != "planned" || items["orders-app"]["status"] != "pending" || items["sim"]["status"] != "manual" || !strings.Contains(items["sim"]["detail"].(string), "never copy") {
		t.Fatalf("plan: %v", mig)
	}
	// Running changes live credentials: admins only.
	e.do("POST", o+"/members", tok, map[string]any{"email": "sm-op@example.test", "display_name": "Op", "role": "operator", "password": "operator-long-password"}, 201)
	e.do("POST", o+"/secret-migrations/"+id+"/run", e.login("sm-op@example.test", "operator-long-password"), nil, 403)
	e.do("POST", o+"/secret-migrations/"+id+"/run", tok, nil, 202)
	e.do("POST", o+"/secret-migrations/"+id+"/run", tok, nil, 409)
	e.drive(func() bool { return e.do("GET", o+"/secret-migrations/"+id, tok, nil, 200)["status"] != "running" })
	mig = e.do("GET", o+"/secret-migrations/"+id, tok, nil, 200)
	for _, it := range mig["items"].([]any) {
		items[m(it)["connection"].(string)] = m(it)
	}
	it := items["orders-app"]
	res := m(it["result"])
	if mig["status"] != "completed_with_manual" || it["status"] != "reissued" || res["principal"] != "app_rot" || res["applied"] != true || res["new_verified"] != true || res["old_rejected"] != true {
		t.Fatalf("migration: %v", mig)
	}
	target := it["target_ref"].(string)
	if !strings.HasPrefix(target, "vault:secret/aetherion-e2e/orders-app-") {
		t.Fatalf("target ref: %s", target)
	}

	// The issuer refuses the old password; the new one lives only in Vault and works.
	if err := login(oldPass); err == nil {
		t.Fatal("the old password must be refused")
	}
	mount, path, field, _ := secrets.ParseVaultRef(strings.TrimPrefix(target, "vault:"))
	req, _ := http.NewRequest("GET", vaultAddr+"/v1/"+mount+"/data/"+path, nil)
	req.Header.Set("X-Vault-Token", vaultToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var kv struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&kv)
	resp.Body.Close()
	newPass := kv.Data.Data[field]
	if len(newPass) < 40 || login(newPass) != nil {
		t.Fatalf("new password from Vault must log in (len %d)", len(newPass))
	}
	// The connection now uses the Vault reference and still works.
	var sref string
	if err := e.srv.DB.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT secret_ref FROM connections WHERE id=$1`, pg).Scan(&sref)
	}); err != nil || sref != target {
		t.Fatalf("connection ref: %q %v", sref, err)
	}
	e.do("POST", o+"/connections/"+pg+"/discover", tok, nil, 202)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+pg, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})

	// Neither password appears in job inputs, job results, audit payloads or API responses.
	if err := e.srv.DB.System(ctx, func(tx pgx.Tx) error {
		var n int
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM jobs WHERE input::text LIKE '%'||$1||'%' OR input::text LIKE '%'||$2||'%' OR COALESCE(result::text,'') LIKE '%'||$1||'%' OR COALESCE(result::text,'') LIKE '%'||$2||'%')
			+ (SELECT count(*) FROM audit_log WHERE payload::text LIKE '%'||$1||'%' OR payload::text LIKE '%'||$2||'%')
			+ (SELECT count(*) FROM secret_migration_items WHERE COALESCE(result::text,'') LIKE '%'||$2||'%')`, oldPass, newPass).Scan(&n)
		if err == nil && n != 0 {
			return fmt.Errorf("%d rows contain a credential", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(mig); strings.Contains(string(b), newPass) || strings.Contains(string(b), oldPass) {
		t.Fatal("API response leaks a credential")
	}
	if lastAuditSeqAction(e, tok, "secret_migration.reissued") == 0 {
		t.Fatal("re-issue must be audited")
	}
}
