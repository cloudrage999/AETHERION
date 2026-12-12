package api_test

// Execution egress controls end to end (CAP-SEC-018): with a worker egress allowlist that
// does not cover a connection's destination, the job fails before its credential is
// fetched, permanently and with the egress_denied code; the same connection works once the
// destination is allowed; and providers refuse at dial time too, on the resolved address.

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"github.com/aetherion/aetherion/providers/postgres"
)

func TestWorkerEgress(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	host, user, pass, dbname := targetDSN()
	cfg := map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}

	only := func(cidrs string) {
		a, err := netguard.ParsePrefixes(cidrs)
		if err != nil {
			t.Fatal(err)
		}
		netguard.Install(&netguard.Policy{Allow: a})
	}
	t.Cleanup(func() { netguard.Install(nil) })
	only("10.255.255.0/24") // the target (loopback here) is outside the allowlist

	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "target", "provider": "postgresql", "discover": true, "secret_ref": ref, "config": cfg}, 201)["connection"].(map[string]any)["id"].(string)
	var last string
	e.drive(func() bool {
		c := e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)
		last, _ = c["last_error"].(string)
		return c["status"] == "error"
	})
	if !strings.Contains(last, "egress") {
		t.Fatalf("discovery failed for another reason: %q", last)
	}
	var attempts, issued int
	var class string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(e.ctx, `SELECT attempt, coalesce(error_class,'') FROM jobs WHERE kind='discovery.run' ORDER BY created_at DESC LIMIT 1`).Scan(&attempts, &class); err != nil {
			return err
		}
		return tx.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action='credential.issued' AND target=$1`, "connection:"+conn).Scan(&issued)
	}); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || class != provider.ClassPermanent {
		t.Fatalf("an egress refusal must fail once, permanently: attempt %d class %q", attempts, class)
	}
	// The credential was never handed out for the refused destination.
	if issued != 0 {
		t.Fatalf("credential issued %d times for a refused destination", issued)
	}

	// Allowed: the same connection discovers.
	only("127.0.0.0/8,::1/128")
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})

	// Dial-time enforcement in the provider itself, without the worker's preflight.
	only("10.255.255.0/24")
	err := postgres.New().Health(context.Background(), provider.Connection{ID: "x", Config: cfg, Secret: pass})
	if n := provider.Normalize(err); !netguard.IsRefused(err) || n.Code != provider.CodeEgressDenied {
		t.Fatalf("postgres dial not refused: %v (%s)", err, n.Code)
	}
}
