package vaultpki

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveVaultPKI runs the certificate lifecycle against a real Vault with the PKI and KV v2
// engines (scripts/test-targets.sh kms): issue into a KV path, rotate with revocation of the
// replaced certificate, revoke by serial, discover with expiry, and refuse names outside the
// role, unknown roles and bad input. The private key never appears in plan or apply output.
func TestLiveVaultPKI(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_TRANSIT", "scripts/test-targets.sh kms")
	conn := provider.Connection{ID: "v", Config: map[string]any{"url": base, "allow_http": true}, Secret: providertest.Env(t, "AETHER_TEST_TRANSIT_TOKEN", "")}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatalf("health: %v", err)
	}
	bad := conn
	bad.Secret = "wrong"
	providertest.AuthRefused(t, p, bad)

	path := fmt.Sprintf("services/checkout-%d/tls", time.Now().UnixNano()%1e9)
	params := map[string]any{"role": "services", "common_name": "checkout.example.test", "alt_names": "api.example.test", "ttl": "48h", "store_path": path}
	providertest.Refused(t, p, conn, "vaultpki.issue_certificate", map[string]any{"role": "nope", "common_name": "a.example.test", "store_path": path})
	providertest.Refused(t, p, conn, "vaultpki.issue_certificate", map[string]any{"role": "services", "common_name": "bad name!", "store_path": path})
	providertest.Refused(t, p, conn, "vaultpki.issue_certificate", map[string]any{"role": "services", "common_name": "a.example.test", "store_path": "../x"})
	providertest.Refused(t, p, conn, "vaultpki.revoke_certificate", map[string]any{"serial": "zz"})

	pl, _ := providertest.Cycle(t, p, conn, "vaultpki.issue_certificate", params, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("first issue plan: %+v", pl)
	}
	c, _ := client(conn)
	first, _, err := c.stored(ctx, path)
	if err != nil || first == "" {
		t.Fatalf("stored serial: %q %v", first, err)
	}

	// A name the role does not allow is refused by Vault at apply time; nothing is stored.
	if _, err := p.Apply(ctx, conn, provider.ChangeRequest{Operation: "vaultpki.issue_certificate", Params: map[string]any{"role": "services", "common_name": "evil.example.com", "store_path": path}}); err == nil {
		t.Fatal("a name outside the role was issued")
	}
	if s, _, _ := c.stored(ctx, path); s != first {
		t.Fatalf("refused issue changed the stored certificate: %s", s)
	}

	// Rotation revokes the replaced certificate.
	params["revoke_previous"] = true
	pl, _ = providertest.Cycle(t, p, conn, "vaultpki.issue_certificate", params, provider.Verified)
	if pl.Changes[0].Action != "update" || pl.Facts["previous_serial"] != first || len(pl.Changes) != 2 {
		t.Fatalf("rotation plan: %+v", pl)
	}
	second, prev, _ := c.stored(ctx, path)
	if second == first || prev != first {
		t.Fatalf("rotation stored %s (previous %s)", second, prev)
	}
	old, _ := c.cert(ctx, first)
	if old == nil || old.RevokedAt == 0 {
		t.Fatal("replaced certificate not revoked")
	}

	// Discovery reports the certificates with expiry and revocation.
	obs, n := providertest.Discover(t, p, conn)
	if n["vaultpki.issuer"] < 1 || n["vaultpki.role"] < 1 || n["tls.certificate"] < 2 {
		t.Fatalf("discovered %v", n)
	}
	seen := 0
	for _, e := range obs.Entities {
		if e.Type != "tls.certificate" {
			continue
		}
		switch e.Attrs["serial"] {
		case first:
			seen++
			if e.Attrs["revoked"] != true {
				t.Fatalf("revoked certificate discovered as live: %v", e.Attrs)
			}
		case second:
			seen++
			if d := e.Attrs["days_left"].(int); e.Attrs["revoked"] != false || d < 1 || d > 2 || e.Name != "checkout.example.test" {
				t.Fatalf("current certificate: %v", e.Attrs)
			}
		}
	}
	if seen != 2 {
		t.Fatal("issued certificates not discovered")
	}

	// Revocation by serial, then the plan is a no-op.
	providertest.Cycle(t, p, conn, "vaultpki.revoke_certificate", map[string]any{"serial": second}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "vaultpki.revoke_certificate", map[string]any{"serial": second}); !pl.Noop {
		t.Fatalf("revoking again must be a no-op: %+v", pl)
	}
	// A revoked stored certificate fails verification of the issue.
	vr, err := p.Verify(ctx, conn, provider.ChangeRequest{Operation: "vaultpki.issue_certificate", Params: params})
	if err != nil || vr.Outcome != provider.VerifyFailed {
		t.Fatalf("verify of a revoked stored certificate: %v %+v", err, vr)
	}
	out, err := p.Apply(ctx, conn, provider.ChangeRequest{Operation: "vaultpki.issue_certificate", Params: map[string]any{"role": "services", "common_name": "other.example.test", "store_path": path + "-2"}})
	if err != nil || strings.Contains(fmt.Sprint(out), "PRIVATE KEY") || strings.Contains(fmt.Sprint(pl), "PRIVATE KEY") {
		t.Fatalf("private key leaked into apply output or plan: %v", err)
	}
}
